
"""
Combined, read-only assessment of historical handover evidence.

This module:
- Reads one imported assessment batch from SQLite in read-only mode.
- Assesses record quality and freshness independently.
- Uses quality_for_finding links to assign freshness categories to
  security findings.
- Preserves source-reported fields without modifying them.
- Does not write to the database or perform network activity.
"""

import json
import sqlite3
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from src.database.handover_freshness import (
    assess_record_freshness,
    load_freshness_policy,
)
from src.database.handover_quality import (
    assess_handover_record_quality,
    extract_raw_record,
)


DEFAULT_DB_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "processed"
    / "evidence_production.db"
)

DEFAULT_BATCH_ID = "baseline-01-02"

QUALITY_LINK_TYPE = "quality_for_finding"
FINDING_RECORD_TYPE = "security-observations-register"
QUALITY_RECORD_TYPE = "evidence-quality-inventory"


def _normalize_assessment_time(value: datetime | str) -> str:
    """Require an explicit timezone-aware assessment time."""

    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()

        if text.endswith("Z"):
            text = text[:-1] + "+00:00"

        parsed = datetime.fromisoformat(text)
    else:
        raise TypeError(
            "assessed_at_utc must be a datetime or ISO timestamp string."
        )

    if parsed.tzinfo is None:
        raise ValueError(
            "assessed_at_utc must include timezone information."
        )

    return parsed.astimezone(timezone.utc).isoformat()


def _connect_read_only(db_path: Path) -> sqlite3.Connection:
    """Open an existing SQLite database without write access."""

    if not db_path.is_file():
        raise FileNotFoundError(f"Database not found: {db_path}")

    uri = db_path.resolve().as_uri() + "?mode=ro"

    connection = sqlite3.connect(uri, uri=True)
    connection.row_factory = sqlite3.Row

    # Enforce query-only mode as an additional safeguard.
    connection.execute("PRAGMA query_only = ON")

    return connection


def _rows_as_dicts(cursor: sqlite3.Cursor) -> list[dict[str, Any]]:
    return [dict(row) for row in cursor.fetchall()]


def _load_batch_records(
    connection: sqlite3.Connection,
    batch_id: str,
) -> list[dict[str, Any]]:
    cursor = connection.execute(
        """
        SELECT *
        FROM assessment_records
        WHERE batch_id = ?
        ORDER BY record_type, record_key, record_id
        """,
        (batch_id,),
    )

    return _rows_as_dicts(cursor)


def _load_batch_files(
    connection: sqlite3.Connection,
    batch_id: str,
) -> dict[Any, dict[str, Any]]:
    cursor = connection.execute(
        """
        SELECT *
        FROM assessment_files
        WHERE batch_id = ?
        """,
        (batch_id,),
    )

    return {
        row["file_id"]: dict(row)
        for row in cursor.fetchall()
    }


def _load_quality_links(
    connection: sqlite3.Connection,
    batch_id: str,
) -> dict[Any, dict[str, Any]]:
    """
    Return one linked quality record per security finding.

    Link direction in this handover:
        source = evidence-quality-inventory
        target = security-observations-register
    """

    cursor = connection.execute(
        """
        SELECT
            link.source_record_id,
            link.target_record_id,
            source.record_type AS source_record_type,
            source.record_key AS source_record_key,
            source.raw_record_json AS source_raw_record_json,
            target.record_type AS target_record_type,
            target.record_key AS target_record_key
        FROM assessment_record_links AS link
        JOIN assessment_records AS source
          ON source.record_id = link.source_record_id
         AND source.batch_id = link.batch_id
        JOIN assessment_records AS target
          ON target.record_id = link.target_record_id
         AND target.batch_id = link.batch_id
        WHERE link.batch_id = ?
          AND link.link_type = ?
        ORDER BY link.target_record_id
        """,
        (batch_id, QUALITY_LINK_TYPE),
    )

    links_by_finding: dict[Any, dict[str, Any]] = {}

    for row in cursor.fetchall():
        link = dict(row)

        if link["source_record_type"] != QUALITY_RECORD_TYPE:
            raise ValueError(
                "Unexpected source type in quality_for_finding link: "
                f"{link['source_record_type']!r}"
            )

        if link["target_record_type"] != FINDING_RECORD_TYPE:
            raise ValueError(
                "Unexpected target type in quality_for_finding link: "
                f"{link['target_record_type']!r}"
            )

        target_id = link["target_record_id"]

        if target_id in links_by_finding:
            raise ValueError(
                "More than one quality record is linked to finding "
                f"{target_id!r}."
            )

        raw_quality = link["source_raw_record_json"]

        try:
            decoded = json.loads(raw_quality) if raw_quality else {}
        except (TypeError, json.JSONDecodeError):
            decoded = {}

        if not isinstance(decoded, dict):
            decoded = {}

        evidence_type = decoded.get("Evidence_Type")

        if not isinstance(evidence_type, str) or not evidence_type.strip():
            raise ValueError(
                "Linked quality record has no usable Evidence_Type: "
                f"{link['source_record_key']!r}"
            )

        link["evidence_type"] = evidence_type.strip().lower()
        links_by_finding[target_id] = link

    return links_by_finding


def _prepare_finding_for_freshness(
    record: dict[str, Any],
    linked_quality: dict[str, Any],
) -> dict[str, Any]:
    """
    Supply the linked Evidence_Type to the freshness helper.

    The original finding dictionary and its raw JSON are not modified.
    The finding's own observed_at and timestamp_precision remain in use.
    """

    prepared = dict(record)

    raw_record = extract_raw_record(record)
    raw_record = dict(raw_record)

    raw_record["Evidence_Type"] = linked_quality["evidence_type"]

    prepared["raw_record_json"] = json.dumps(
        raw_record,
        sort_keys=True,
    )

    return prepared


def _counter(values: list[Any]) -> dict[str, int]:
    return dict(
        sorted(
            Counter(
                str(value) if value is not None else "NULL"
                for value in values
            ).items()
        )
    )


def _build_summary(
    results: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build deterministic summary counts from assessment results."""

    freshness_statuses = [
        item["freshness"]["calculated_freshness_status"]
        for item in results
    ]

    policy_categories = [
        item["freshness"]["policy_category"]
        for item in results
    ]

    timestamp_qualities = [
        item["quality"]["timestamp_quality"]
        for item in results
    ]

    provenance_statuses = [
        item["quality"]["provenance_status"]
        for item in results
    ]

    integrity_statuses = [
        item["quality"]["source_integrity_status"]
        for item in results
    ]

    validation_statuses = [
        item["quality"]["source_validation_interpretation"]
        for item in results
    ]

    record_types = [
        item["record_type"]
        for item in results
    ]

    return {
        "total_records_assessed": len(results),
        "record_type_counts": _counter(record_types),
        "freshness_status_counts": _counter(freshness_statuses),
        "policy_category_counts": _counter(policy_categories),
        "timestamp_quality_counts": _counter(timestamp_qualities),
        "provenance_status_counts": _counter(provenance_statuses),
        "source_integrity_status_counts": _counter(integrity_statuses),
        "source_validation_interpretation_counts": _counter(
            validation_statuses
        ),
    }


def assess_handover_batch(
    db_path: str | Path = DEFAULT_DB_PATH,
    batch_id: str = DEFAULT_BATCH_ID,
    assessed_at_utc: datetime | str | None = None,
    policy_path: str | Path | None = None,
) -> dict[str, Any]:
    """
    Assess every record in one imported handover batch.

    assessed_at_utc is mandatory in practice. It is deliberately not
    inferred from the database, source records, or the system clock.

    Returns an in-memory dictionary. No database writes are performed.
    """

    if assessed_at_utc is None:
        raise ValueError(
            "Provide an explicit assessed_at_utc timestamp."
        )

    assessment_time = _normalize_assessment_time(assessed_at_utc)

    database_path = Path(db_path).expanduser().resolve()

    if policy_path is None:
        policy = load_freshness_policy()
    else:
        policy = load_freshness_policy(Path(policy_path))

    connection = _connect_read_only(database_path)

    try:
        batch_cursor = connection.execute(
            """
            SELECT *
            FROM assessment_batches
            WHERE batch_id = ?
            """,
            (batch_id,),
        )

        batch_row = batch_cursor.fetchone()

        if batch_row is None:
            raise ValueError(
                f"Assessment batch not found: {batch_id}"
            )

        batch = dict(batch_row)

        if batch.get("assessment_mode") != "offline":
            raise ValueError(
                "This assessment module only accepts offline batches."
            )

        records = _load_batch_records(connection, batch_id)
        files_by_id = _load_batch_files(connection, batch_id)
        quality_links = _load_quality_links(connection, batch_id)

        finding_ids = {
            record["record_id"]
            for record in records
            if record["record_type"] == FINDING_RECORD_TYPE
        }

        linked_finding_ids = set(quality_links)

        missing_quality_links = finding_ids - linked_finding_ids
        unexpected_quality_links = linked_finding_ids - finding_ids

        if missing_quality_links:
            raise ValueError(
                "Security findings without quality links: "
                f"{len(missing_quality_links)}"
            )

        if unexpected_quality_links:
            raise ValueError(
                "Quality links target records outside the finding set."
            )

        results: list[dict[str, Any]] = []

        for record in records:
            file_info = files_by_id.get(record.get("file_id"), {})

            # Assess source quality independently for every record.
            quality_result = assess_handover_record_quality(
                record=record,
                file_info=file_info,
            )

            # Determine the category for freshness assessment.
            freshness_record = record
            linked_quality_info: Optional[dict[str, Any]] = None

            if record["record_type"] == FINDING_RECORD_TYPE:
                linked_quality_info = quality_links[record["record_id"]]

                freshness_record = _prepare_finding_for_freshness(
                    record,
                    linked_quality_info,
                )

            freshness_result = assess_record_freshness(
                record=freshness_record,
                policy=policy,
                assessed_at_utc=assessment_time,
            )

            # Make the category mapping transparent in the output.
            if linked_quality_info is not None:
                freshness_result["category_source"] = (
                    "Linked evidence-quality-inventory record"
                )
                freshness_result["linked_quality_record_key"] = (
                    linked_quality_info["source_record_key"]
                )
                freshness_result["linked_evidence_type"] = (
                    linked_quality_info["evidence_type"]
                )
                freshness_result["observation_timestamp_source"] = (
                    "Security finding's own observed_at field"
                )
            elif record["record_type"] == QUALITY_RECORD_TYPE:
                freshness_result["category_source"] = (
                    "This evidence-quality record's Evidence_Type"
                )
            else:
                freshness_result["category_source"] = (
                    "Direct record-type policy mapping, if configured"
                )

            results.append(
                {
                    "batch_id": batch_id,
                    "record_id": record["record_id"],
                    "record_type": record["record_type"],
                    "record_key": record["record_key"],
                    "asset_ref": record.get("asset_ref"),
                    "ip_address": record.get("ip_address"),
                    "port": record.get("port"),
                    "file_id": record.get("file_id"),
                    "source_file": file_info.get("relative_path"),
                    "source_row_number": record.get("source_row_number"),
                    "quality": quality_result,
                    "freshness": freshness_result,
                }
            )

        return {
            "assessment_metadata": {
                "batch_id": batch_id,
                "scope_id": batch.get("scope_id"),
                "institution": batch.get("institution"),
                "assessment_mode": batch.get("assessment_mode"),
                "data_classification": batch.get("data_classification"),
                "archive_sha256": batch.get("archive_sha256"),
                "manifest_sha256": batch.get("manifest_sha256"),
                "assessed_at_utc": assessment_time,
                "freshness_policy_version": policy.get("policy_version"),
                "freshness_policy_status": policy.get("policy_status"),
                "database_path": str(database_path),
                "database_access": "READ ONLY",
                "database_modified": False,
                "network_activity_performed": False,
            },
            "summary": _build_summary(results),
            "records": results,
        }

    finally:
        connection.close()
