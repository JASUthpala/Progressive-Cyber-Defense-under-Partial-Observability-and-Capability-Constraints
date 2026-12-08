
"""Human-review prioritization for the historical UWU evidence handover.

Reads:
- The existing handover assessment JSON.
- The imported handover records and relationship tables in SQLite.

Writes:
- A prioritized JSON review.
- A CSV action register.
- A Markdown human-review report.

The production database is opened read-only. No network activity is performed.
Proposed priorities describe review order, not technical security severity.
"""

import argparse
import csv
import hashlib
import json
import os
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_DB = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "evidence_production.db"
)

DEFAULT_ASSESSMENT = (
    PROJECT_ROOT
    / "data"
    / "restricted"
    / "handover_assessments"
    / "baseline-01-02"
    / "handover_assessment_baseline-01-02_20261208T000000Z.json"
)

DEFAULT_OUTPUT_DIR = (
    PROJECT_ROOT
    / "data"
    / "restricted"
    / "handover_assessments"
    / "baseline-01-02"
)

EXPECTED_LINK_COUNTS = {
    "action_for_gap": 111,
    "gap_for_finding": 111,
    "quality_for_finding": 85,
}

CSV_FIELDS = [
    "item_type",
    "record_id",
    "record_key",
    "record_type",
    "asset_ref",
    "review_queue",
    "proposed_review_priority",
    "review_reason",
    "original_source_priority",
    "original_risk_priority",
    "original_evidence_status",
    "original_validation_status",
    "original_authorization_status",
    "original_gap_status",
    "original_action_status",
    "original_freshness_status",
    "calculated_freshness_status",
    "timestamp_quality",
    "policy_category",
    "linked_gap_record_keys",
    "linked_finding_record_keys",
    "linked_quality_record_key",
    "source_category",
    "source_observation",
    "potential_impact",
    "required_action",
    "recommended_action",
]


def sha256_file(path):
    digest = hashlib.sha256()

    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def load_json(path):
    with Path(path).open(encoding="utf-8") as handle:
        return json.load(handle)


def clean(value):
    if value is None:
        return None

    if isinstance(value, str):
        value = value.strip()
        return value if value else None

    return value


def parse_json_field(value):
    if isinstance(value, dict):
        return value

    if not value:
        return {}

    try:
        parsed = json.loads(value)
        return parsed if isinstance(parsed, dict) else {}
    except (TypeError, json.JSONDecodeError):
        return {}


def classify_finding(raw):
    """Classify a finding by its original source Evidence_Status."""
    status = clean(raw.get("Evidence_Status"))

    if status == "Potential security concern":
        return {
            "review_queue": "Q2_ADMINISTRATOR_VALIDATION",
            "proposed_review_priority": "R2",
            "review_reason": (
                "Potential security concern requires administrator "
                "validation. This is not a confirmed vulnerability."
            ),
        }

    if status == "Evidence gap":
        return {
            "review_queue": "Q3_EVIDENCE_COMPLETENESS",
            "proposed_review_priority": "R3",
            "review_reason": (
                "The source classifies this record as an evidence gap. "
                "Resolve missing assessment information before drawing "
                "a security conclusion."
            ),
        }

    if status == "Observed condition":
        return {
            "review_queue": "Q4_OBSERVATION_CONTEXT",
            "proposed_review_priority": "R4",
            "review_reason": (
                "Review the recorded condition and its context. "
                "The source classification does not independently "
                "confirm a vulnerability."
            ),
        }

    return {
        "review_queue": "Q6_CLASSIFICATION_REVIEW",
        "proposed_review_priority": "R6",
        "review_reason": (
            "The source evidence status is missing or unrecognized; "
            "administrator clarification is required."
        ),
    }


def classify_gap(raw):
    """Classify a gap by its original Gap_Type."""
    gap_type = clean(raw.get("Gap_Type"))

    if gap_type == "Missing assessment information":
        return {
            "review_queue": "Q3_EVIDENCE_COMPLETENESS",
            "proposed_review_priority": "R3",
            "review_reason": (
                "Required assessment information is missing. "
                "Identify the missing information and its authoritative "
                "source."
            ),
        }

    if gap_type == "Missing observation timestamp":
        return {
            "review_queue": "Q4_TIMESTAMP_RECONCILIATION",
            "proposed_review_priority": "R4",
            "review_reason": (
                "The observation timestamp is missing. Seek original "
                "collection records; do not substitute record-update "
                "or file-modification times."
            ),
        }

    if gap_type == "Limited timestamp precision":
        return {
            "review_queue": "Q4_TIMESTAMP_RECONCILIATION",
            "proposed_review_priority": "R4",
            "review_reason": (
                "The source provides limited timestamp precision. "
                "Retain the date-only limitation unless an authoritative "
                "time value can be recovered."
            ),
        }

    if gap_type == "Evidence refresh review":
        return {
            "review_queue": "Q5_EVIDENCE_REFRESH_REVIEW",
            "proposed_review_priority": "R5",
            "review_reason": (
                "Review whether the existing evidence remains suitable "
                "for the intended assessment. Any new collection "
                "requires separate authorization."
            ),
        }

    return {
        "review_queue": "Q6_GAP_CLASSIFICATION_REVIEW",
        "proposed_review_priority": "R6",
        "review_reason": (
            "The gap type is missing or unrecognized and requires "
            "administrator clarification."
        ),
    }


def classify_action(raw):
    """Apply the authorization gate to each action-register record."""
    authorization = clean(raw.get("Authorization_Status"))

    if authorization == "Authorization review required":
        return {
            "review_queue": "Q1_AUTHORIZATION_GATE",
            "proposed_review_priority": "R1",
            "review_reason": (
                "Authorization review is required before any activity "
                "that would involve additional evidence collection. "
                "This record does not authorize collection."
            ),
        }

    if authorization == "Offline review permitted":
        return {
            "review_queue": "Q2_AUTHORIZED_OFFLINE_REVIEW",
            "proposed_review_priority": "R2",
            "review_reason": (
                "The source permits offline review. Continue only with "
                "existing authorized evidence; no live testing is "
                "implied or permitted."
            ),
        }

    return {
        "review_queue": "Q1_AUTHORIZATION_CLARIFICATION",
        "proposed_review_priority": "R1",
        "review_reason": (
            "Authorization status is missing or unrecognized. "
            "Clarify authorization before considering any activity."
        ),
    }


def open_read_only_database(db_path):
    db_path = Path(db_path).resolve()

    if not db_path.is_file():
        raise FileNotFoundError(f"Database not found: {db_path}")

    connection = sqlite3.connect(
        f"file:{db_path}?mode=ro",
        uri=True,
    )
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA query_only = ON")

    return connection


def load_database_records(connection, batch_id):
    rows = connection.execute(
        """
        SELECT
            record_id,
            record_key,
            record_type,
            asset_ref,
            ip_address,
            port,
            raw_record_json
        FROM assessment_records
        WHERE batch_id = ?
        """,
        (batch_id,),
    ).fetchall()

    records = {}

    for row in rows:
        item = dict(row)
        item["raw"] = parse_json_field(item.pop("raw_record_json"))
        records[item["record_id"]] = item

    return records


def load_relationships(connection, batch_id, records):
    rows = connection.execute(
        """
        SELECT
            source_record_id,
            target_record_id,
            link_type,
            referenced_key
        FROM assessment_record_links
        WHERE batch_id = ?
        """,
        (batch_id,),
    ).fetchall()

    links = defaultdict(list)
    counts = Counter()

    for row in rows:
        link = dict(row)
        link_type = link["link_type"]
        source_id = link["source_record_id"]
        target_id = link["target_record_id"]

        if source_id not in records or target_id not in records:
            raise ValueError(
                f"Relationship references a missing record: {link}"
            )

        source_type = records[source_id]["record_type"]
        target_type = records[target_id]["record_type"]

        expected_directions = {
            "action_for_gap": (
                "evidence-action-register",
                "evidence-gap-register",
            ),
            "gap_for_finding": (
                "evidence-gap-register",
                "security-observations-register",
            ),
            "quality_for_finding": (
                "evidence-quality-inventory",
                "security-observations-register",
            ),
        }

        if link_type not in expected_directions:
            raise ValueError(
                f"Unexpected relationship type: {link_type}"
            )

        if (source_type, target_type) != expected_directions[link_type]:
            raise ValueError(
                f"Incorrect relationship direction for {link_type}: "
                f"{source_type} -> {target_type}"
            )

        links[link_type].append(link)
        counts[link_type] += 1

    for link_type, expected_count in EXPECTED_LINK_COUNTS.items():
        actual_count = counts.get(link_type, 0)

        if actual_count != expected_count:
            raise ValueError(
                f"{link_type} count mismatch: "
                f"expected {expected_count}, got {actual_count}"
            )

    return links, dict(counts)


def index_assessment_records(assessment):
    indexed = {}

    for record in assessment.get("records", []):
        record_id = record.get("record_id")

        if not record_id:
            raise ValueError(
                "An assessment record has no record_id."
            )

        if record_id in indexed:
            raise ValueError(
                f"Duplicate assessment record_id: {record_id}"
            )

        indexed[record_id] = record

    return indexed


def build_relationship_maps(links, records):
    action_to_gaps = defaultdict(list)
    gap_to_findings = defaultdict(list)
    finding_to_quality = defaultdict(list)

    for link in links["action_for_gap"]:
        action_to_gaps[link["source_record_id"]].append(
            link["target_record_id"]
        )

    for link in links["gap_for_finding"]:
        gap_to_findings[link["source_record_id"]].append(
            link["target_record_id"]
        )

    for link in links["quality_for_finding"]:
        finding_to_quality[link["target_record_id"]].append(
            link["source_record_id"]
        )

    for finding_id, quality_ids in finding_to_quality.items():
        if len(quality_ids) != 1:
            raise ValueError(
                "Each security finding must have exactly one linked "
                f"quality record: {finding_id}"
            )

    return action_to_gaps, gap_to_findings, finding_to_quality


def make_review_item(
    item_type,
    record,
    assessment_record,
    classification,
):
    raw = record["raw"]
    quality = assessment_record.get("quality", {})
    freshness = assessment_record.get("freshness", {})

    return {
        "item_type": item_type,
        "record_id": record["record_id"],
        "record_key": record["record_key"],
        "record_type": record["record_type"],
        "asset_ref": record.get("asset_ref"),
        "review_queue": classification["review_queue"],
        "proposed_review_priority": classification[
            "proposed_review_priority"
        ],
        "review_reason": classification["review_reason"],

        # Preserve original source values separately.
        "original_source_priority": clean(raw.get("Priority")),
        "original_risk_priority": clean(raw.get("Risk_Priority")),
        "original_evidence_status": clean(raw.get("Evidence_Status")),
        "original_validation_status": clean(raw.get("Validation_Status")),
        "original_authorization_status": clean(
            raw.get("Authorization_Status")
        ),
        "original_gap_status": clean(raw.get("Gap_Status")),
        "original_action_status": clean(raw.get("Action_Status")),
        "original_freshness_status": clean(raw.get("Freshness_Status")),

        "calculated_freshness_status": freshness.get(
            "calculated_freshness_status"
        ),
        "timestamp_quality": quality.get("timestamp_quality"),
        "policy_category": freshness.get("policy_category"),

        "linked_gap_record_keys": [],
        "linked_finding_record_keys": [],
        "linked_quality_record_key": None,

        "source_category": clean(raw.get("Category")),
        "source_observation": clean(raw.get("Observation")),
        "potential_impact": clean(raw.get("Potential_Impact")),
        "required_action": clean(raw.get("Required_Action")),
        "recommended_action": clean(raw.get("Recommended_Action")),
    }


def build_review_items(
    db_records,
    assessment_records,
    action_to_gaps,
    gap_to_findings,
    finding_to_quality,
):
    items = []

    for record_id, record in db_records.items():
        record_type = record["record_type"]

        if record_type == "security-observations-register":
            classification = classify_finding(record["raw"])
            item_type = "security_finding"

        elif record_type == "evidence-gap-register":
            classification = classify_gap(record["raw"])
            item_type = "evidence_gap"

        elif record_type == "evidence-action-register":
            classification = classify_action(record["raw"])
            item_type = "evidence_action"

        else:
            continue

        assessment_record = assessment_records.get(record_id)

        if assessment_record is None:
            raise ValueError(
                f"Missing assessment result for database record {record_id}"
            )

        item = make_review_item(
            item_type=item_type,
            record=record,
            assessment_record=assessment_record,
            classification=classification,
        )

        if item_type == "evidence_action":
            item["linked_gap_record_keys"] = sorted(
                db_records[gap_id]["record_key"]
                for gap_id in action_to_gaps.get(record_id, [])
            )

        elif item_type == "evidence_gap":
            item["linked_finding_record_keys"] = sorted(
                db_records[finding_id]["record_key"]
                for finding_id in gap_to_findings.get(record_id, [])
            )

        elif item_type == "security_finding":
            quality_ids = finding_to_quality.get(record_id, [])

            if len(quality_ids) != 1:
                raise ValueError(
                    f"Missing quality relationship for finding {record_id}"
                )

            item["linked_quality_record_key"] = db_records[
                quality_ids[0]
            ]["record_key"]

        items.append(item)

    return sorted(
        items,
        key=lambda item: (
            item["proposed_review_priority"],
            item["item_type"],
            item["record_key"],
        ),
    )


def build_summary(items, relationship_counts):
    return {
        "total_review_items": len(items),
        "item_type_counts": dict(
            Counter(item["item_type"] for item in items)
        ),
        "review_queue_counts": dict(
            Counter(item["review_queue"] for item in items)
        ),
        "proposed_review_priority_counts": dict(
            Counter(
                item["proposed_review_priority"]
                for item in items
            )
        ),
        "original_evidence_status_counts": dict(
            Counter(
                item["original_evidence_status"]
                for item in items
                if item["original_evidence_status"]
            )
        ),
        "original_gap_type_counts": dict(
            Counter(
                item["source_category"]
                for item in items
                if item["item_type"] == "evidence_gap"
                and item["source_category"]
            )
        ),
        "authorization_status_counts": dict(
            Counter(
                item["original_authorization_status"]
                for item in items
                if item["original_authorization_status"]
            )
        ),
        "relationship_counts": relationship_counts,
    }


def csv_safe(value):
    if value is None:
        return ""

    if isinstance(value, list):
        return ";".join(str(item) for item in value)

    return str(value).replace("\r", " ").replace("\n", " ")


def write_csv(path, items):
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=CSV_FIELDS,
            extrasaction="ignore",
        )
        writer.writeheader()

        for item in items:
            writer.writerow({
                field: csv_safe(item.get(field))
                for field in CSV_FIELDS
            })


def markdown_table(title, counter):
    lines = [
        f"### {title}",
        "",
        "| Category | Records |",
        "|---|---:|",
    ]

    for key, value in sorted(counter.items()):
        lines.append(f"| {key} | {value} |")

    lines.append("")
    return lines


def build_report(document, items, summary, assessment_hash, database_hash):
    assessment = document["assessment"]
    metadata = assessment.get("assessment_metadata", {})
    original_summary = assessment.get("summary", {})

    lines = [
        "# Historical Handover Human Review and Evidence-Gap Prioritization",
        "",
        "**Classification: RESTRICTED**",
        "",
        "## 1. Purpose and scope",
        "",
        "This report organizes the historical handover records into a "
        "human-review workflow. Proposed priorities represent the order "
        "in which review activities should be considered. They are not "
        "technical severity ratings, vulnerability scores or confirmed "
        "risk levels.",
        "",
        "The assessment is limited to offline analysis of the imported "
        "historical handover. It does not authorize or perform live "
        "host discovery, service assessment, DNS, HTTP or TLS testing, "
        "vulnerability scanning, authenticated checks, penetration "
        "testing or continuous monitoring.",
        "",
        "## 2. Assessment metadata",
        "",
        "| Field | Value |",
        "|---|---|",
    ]

    for key, value in metadata.items():
        if isinstance(value, (dict, list)):
            value = json.dumps(value, ensure_ascii=False)
        lines.append(f"| {key} | {value if value is not None else 'Not supplied'} |")

    lines.extend([
        "",
        "## 3. Review-item summary",
        "",
        f"- Total prioritized review items: **{summary['total_review_items']}**",
        f"- Security findings: **{summary['item_type_counts'].get('security_finding', 0)}**",
        f"- Evidence gaps: **{summary['item_type_counts'].get('evidence_gap', 0)}**",
        f"- Evidence actions: **{summary['item_type_counts'].get('evidence_action', 0)}**",
        "",
    ])

    lines.extend(markdown_table(
        "Proposed review queues",
        summary["review_queue_counts"],
    ))

    lines.extend(markdown_table(
        "Original evidence classifications",
        original_summary.get("record_type_counts", {}),
    ))

    lines.extend(markdown_table(
        "Original freshness assessment",
        original_summary.get("freshness_status_counts", {}),
    ))

    lines.extend(markdown_table(
        "Timestamp quality",
        original_summary.get("timestamp_quality_counts", {}),
    ))

    lines.extend([
        "## 4. Prioritized review workflow",
        "",
        "### Q1 — Authorization gate",
        "",
        "Review action records marked `Authorization review required`. "
        "No additional collection, scanning or testing may be undertaken "
        "on the basis of this handover. Any future activity requires "
        "separate, explicit written authorization and an approved scope.",
        "",
        "### Q2 — Administrator validation and permitted offline review",
        "",
        "Review potential security concerns with the relevant system "
        "administrators. Confirm the asset context, business purpose, "
        "technical configuration and whether the recorded concern is "
        "valid. The 12 source-classified observed conditions should also "
        "be interpreted in context. Offline review permitted does not "
        "mean live testing is permitted.",
        "",
        "### Q3 — Evidence completeness",
        "",
        "Resolve missing assessment information. Identify what evidence "
        "is missing, whether an authoritative historical source exists, "
        "and whether the gap prevents a reliable conclusion.",
        "",
        "### Q4 — Timestamp and observation context",
        "",
        "Investigate missing observation timestamps and limited timestamp "
        "precision. Preserve unknown and date-only values. Do not use "
        "record-update timestamps or file modification times as "
        "observation timestamps.",
        "",
        "### Q5 — Evidence refresh review",
        "",
        "Review whether aging evidence remains suitable for its intended "
        "purpose. A calculated Aging status does not automatically "
        "justify a new scan. Any future collection must be separately "
        "authorized.",
        "",
        "## 5. Interpretation safeguards",
        "",
        "- The 40 potential security concerns are not confirmed "
        "vulnerabilities.",
        "- The 12 observed conditions retain their original source "
        "classification and require contextual interpretation.",
        "- The 33 source-classified evidence gaps remain gaps, not "
        "security vulnerabilities.",
        "- Original source priorities and validation values are retained "
        "separately from proposed review priorities.",
        "- Unknown business criticality must not be converted into an "
        "assumed criticality level.",
        "- Freshness is calculated using the supplied Experimental "
        "policy and must be interpreted as preliminary.",
        "- A source file integrity result is not equivalent to "
        "administrator validation of its contents.",
        "- Relationship links preserve the handover's explicit record "
        "references; IP address equality alone is not used to merge "
        "assets.",
        "",
        "## 6. Authorization and handling",
        "",
        "The 40 action records requiring authorization review must remain "
        "blocked from any activity that requires additional collection "
        "until written authorization is obtained. The 12 records marked "
        "offline review permitted may be handled only within the existing "
        "offline evidence-analysis scope.",
        "",
        "This report is a research review aid. It does not replace "
        "institutional approval, administrator validation or formal "
        "risk acceptance.",
        "",
        "## 7. Reproducibility and source protection",
        "",
        f"- Assessment JSON SHA-256: `{assessment_hash}`",
        f"- Production database SHA-256: `{database_hash}`",
        "- Production database access: read-only.",
        "- Database modifications: none.",
        "- Network activity: none.",
        "- Original source records: preserved.",
        "",
        "## 8. Original assessment summary",
        "",
    ])

    for key, value in original_summary.items():
        lines.append(f"- **{key}:** `{json.dumps(value, ensure_ascii=False)}`")

    lines.extend([
        "",
        "## 9. Output files",
        "",
        "- `prioritized_review_baseline-01-02.json`",
        "- `prioritized_action_register_baseline-01-02.csv`",
        "- `human_review_report_baseline-01-02.md`",
        "",
        "All outputs are restricted research records and must remain in "
        "authorized storage.",
        "",
        "---",
        "",
        "End of human-review prioritization report.",
        "",
    ])

    return "\n".join(lines)


def run_prioritization(
    db_path=DEFAULT_DB,
    assessment_path=DEFAULT_ASSESSMENT,
    output_dir=DEFAULT_OUTPUT_DIR,
):
    db_path = Path(db_path).resolve()
    assessment_path = Path(assessment_path).resolve()
    output_dir = Path(output_dir).resolve()

    if not assessment_path.is_file():
        raise FileNotFoundError(
            f"Assessment JSON not found: {assessment_path}"
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(output_dir, 0o700)

    output_paths = {
        "json": output_dir / "prioritized_review_baseline-01-02.json",
        "csv": output_dir / "prioritized_action_register_baseline-01-02.csv",
        "markdown": output_dir / "human_review_report_baseline-01-02.md",
    }

    existing = [
        str(path) for path in output_paths.values() if path.exists()
    ]

    if existing:
        raise FileExistsError(
            "Refusing to overwrite existing prioritization outputs: "
            + ", ".join(existing)
        )

    document = load_json(assessment_path)
    assessment = document.get("assessment", {})
    assessment_metadata = assessment.get("assessment_metadata", {})

    batch_id = assessment_metadata.get("batch_id")

    if not batch_id:
        raise ValueError(
            "Assessment JSON has no assessment_metadata.batch_id."
        )

    assessment_records = index_assessment_records(assessment)
    assessment_hash = sha256_file(assessment_path)
    database_hash_before = sha256_file(db_path)

    connection = open_read_only_database(db_path)

    try:
        db_records = load_database_records(connection, batch_id)

        links, relationship_counts = load_relationships(
            connection,
            batch_id,
            db_records,
        )

        (
            action_to_gaps,
            gap_to_findings,
            finding_to_quality,
        ) = build_relationship_maps(links, db_records)

        items = build_review_items(
            db_records,
            assessment_records,
            action_to_gaps,
            gap_to_findings,
            finding_to_quality,
        )

    finally:
        connection.close()

    database_hash_after = sha256_file(db_path)

    if database_hash_before != database_hash_after:
        raise RuntimeError(
            "Production database SHA-256 changed during prioritization."
        )

    if len(items) != 248:
        raise ValueError(
            f"Expected 248 review items (85 findings + 111 gaps + "
            f"52 actions), got {len(items)}."
        )

    summary = build_summary(items, relationship_counts)

    output_document = {
        "export_metadata": {
            "export_type": "historical_handover_prioritization",
            "classification": "Restricted",
            "generated_at_utc": datetime.now(
                timezone.utc
            ).isoformat(),
            "batch_id": batch_id,
            "assessment_json_path": str(assessment_path),
            "assessment_json_sha256": assessment_hash,
            "database_path": str(db_path),
            "database_sha256_before": database_hash_before,
            "database_sha256_after": database_hash_after,
            "database_unchanged": True,
            "database_modified": False,
            "network_activity_performed": False,
            "priority_semantics": (
                "Proposed human-review order only; not technical severity."
            ),
        },
        "summary": summary,
        "review_items": items,
    }

    json_text = json.dumps(
        output_document,
        indent=2,
        ensure_ascii=False,
        sort_keys=True,
    )

    output_paths["json"].write_text(
        json_text + "\n",
        encoding="utf-8",
    )
    os.chmod(output_paths["json"], 0o600)

    write_csv(output_paths["csv"], items)
    os.chmod(output_paths["csv"], 0o600)

    report = build_report(
        document=document,
        items=items,
        summary=summary,
        assessment_hash=assessment_hash,
        database_hash=database_hash_after,
    )

    output_paths["markdown"].write_text(
        report,
        encoding="utf-8",
    )
    os.chmod(output_paths["markdown"], 0o600)

    print("\nHistorical handover prioritization completed.")
    print("Batch ID              :", batch_id)
    print("Total review items    :", len(items))
    print("Security findings     :", summary["item_type_counts"].get("security_finding", 0))
    print("Evidence gaps         :", summary["item_type_counts"].get("evidence_gap", 0))
    print("Evidence actions      :", summary["item_type_counts"].get("evidence_action", 0))

    print("\nReview queues:")
    for queue, count in sorted(summary["review_queue_counts"].items()):
        print(f"  {queue}: {count}")

    print("\nRelationship counts:")
    for link_type, count in sorted(relationship_counts.items()):
        print(f"  {link_type}: {count}")

    print("\nOutput files:")
    for label, path in output_paths.items():
        print(f"  {label}: {path}")

    print("\nDatabase unchanged    :", True)
    print("Database writes       : None")
    print("Network activity      : None")

    return output_document


def main():
    parser = argparse.ArgumentParser(
        description=(
            "Prioritize historical handover records for human review."
        )
    )

    parser.add_argument("--db", default=str(DEFAULT_DB))
    parser.add_argument(
        "--assessment",
        default=str(DEFAULT_ASSESSMENT),
    )
    parser.add_argument(
        "--output-dir",
        default=str(DEFAULT_OUTPUT_DIR),
    )

    args = parser.parse_args()

    run_prioritization(
        db_path=args.db,
        assessment_path=args.assessment,
        output_dir=args.output_dir,
    )


if __name__ == "__main__":
    main()
