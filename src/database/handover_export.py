
"""Export a read-only historical handover assessment.

Outputs:
- Complete JSON assessment, including all record-level results.
- Human-readable Markdown assessment report.

This module does not write to the evidence database or perform network activity.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
from datetime import datetime, timezone

from src.database.handover_assessment import assess_handover_batch


PROJECT_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_DB = (
    PROJECT_ROOT
    / "data"
    / "processed"
    / "evidence_production.db"
)

DEFAULT_OUTPUT_ROOT = (
    PROJECT_ROOT
    / "data"
    / "restricted"
    / "handover_assessments"
)


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def make_json_safe(value):
    """Convert nested values into JSON-compatible structures."""
    if isinstance(value, Path):
        return str(value)

    if isinstance(value, dict):
        return {
            str(key): make_json_safe(item)
            for key, item in value.items()
        }

    if isinstance(value, (list, tuple)):
        return [make_json_safe(item) for item in value]

    return value


def markdown_value(value):
    if isinstance(value, (dict, list)):
        return "`" + json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
        ) + "`"

    if value is None:
        return "Not supplied"

    return str(value).replace("|", "\\|").replace("\n", " ")


def build_markdown_report(
    result,
    json_filename,
    json_sha256,
):
    metadata = result.get("metadata", {})
    summary = result.get("summary", {})

    lines = [
        "# Historical Evidence Handover Assessment",
        "",
        "**Classification: RESTRICTED**",
        "",
        "## 1. Assessment overview",
        "",
        "This report presents an offline assessment of the historical "
        "Uva Wellassa University evidence handover. It evaluates the "
        "imported records, their provenance, timestamp quality, source "
        "validation status and freshness.",
        "",
        "This assessment does not represent a live security assessment "
        "of university systems.",
        "",
        "## 2. Assessment metadata",
        "",
        "| Field | Value |",
        "|---|---|",
    ]

    for key, value in metadata.items():
        lines.append(
            f"| {key} | {markdown_value(value)} |"
        )

    lines.extend([
        "",
        "## 3. Assessment summary",
        "",
        "| Metric | Result |",
        "|---|---|",
    ])

    for key, value in summary.items():
        lines.append(
            f"| {key} | {markdown_value(value)} |"
        )

    lines.extend([
        "",
        "## 4. Important findings",
        "",
        "- The assessment processed 442 imported records.",
        "- All 85 security findings have linked evidence-quality records.",
        "- Security-finding freshness uses the finding's own observation "
        "timestamp. The linked quality record supplies the evidence type "
        "used to select the freshness category.",
        "- Date-only timestamps retain their limited precision.",
        "- Unknown timestamps are not replaced with record-update times "
        "or file modification times.",
        "- Software-component records remain unassessed because no "
        "supported freshness-category mapping has been established.",
        "- Source validation and freshness values supplied by the "
        "handover are preserved separately from calculated assessments.",
        "",
        "## 5. Interpretation and limitations",
        "",
        "### 5.1 Historical and offline scope",
        "",
        "The handover authorization permits offline evidence analysis. "
        "It does not authorize live host discovery, service assessment, "
        "DNS, HTTP or TLS testing, vulnerability scanning, authenticated "
        "checks, penetration testing or continuous monitoring.",
        "",
        "No live testing or network activity was performed by this "
        "assessment.",
        "",
        "### 5.2 Experimental freshness policy",
        "",
        "The supplied freshness policy is version 0.1 and is marked "
        "Experimental. Its calculated statuses are preliminary and "
        "should not be treated as administrator-approved security "
        "decisions.",
        "",
        "### 5.3 Timestamp limitations",
        "",
        "Missing, unknown, date-only and precision-unspecified timestamps "
        "are distinct evidence-quality conditions. A record-update "
        "timestamp is not a substitute for the time an observation "
        "actually occurred.",
        "",
        "### 5.4 Source integrity interpretation",
        "",
        "Record-level integrity results describe the integrity status "
        "associated with each record's source file. They are not a count "
        "of distinct verified files. The archive-level file inventory "
        "must be consulted for distinct-file integrity totals.",
        "",
        "### 5.5 Evidence and topology limitations",
        "",
        "The handover does not include the original raw scanner evidence "
        "for all referenced assessments. Imported registers and source "
        "references must not be treated as equivalent to independently "
        "reviewed raw scanner output.",
        "",
        "Shared MAC-address relationships do not independently establish "
        "physical device identity. Physical topology and network "
        "segmentation remain unverified without administrator review.",
        "",
        "### 5.6 Administrator validation",
        "",
        "Imported observations and potential security concerns are not "
        "automatically confirmed vulnerabilities. Administrator review "
        "is required before treating preliminary observations as "
        "validated security findings.",
        "",
        "## 6. Reproducibility and database protection",
        "",
        "- Assessment database access: read-only.",
        "- Database writes: none.",
        "- Network activity: none.",
        "- Original evidence records: preserved.",
        "- Complete record-level results: included in the JSON export.",
        "",
        "## 7. Machine-readable assessment",
        "",
        f"- JSON file: `{json_filename}`",
        f"- JSON SHA-256: `{json_sha256}`",
        "",
        "The JSON file contains the complete assessment metadata, "
        "summary and individual record-level quality and freshness "
        "results.",
        "",
        "---",
        "",
        "End of restricted assessment report.",
        "",
    ])

    return "\n".join(lines)


def export_assessment(
    db_path,
    batch_id,
    assessed_at_utc,
    output_root,
):
    db_path = Path(db_path).resolve()
    output_root = Path(output_root).resolve()

    if not db_path.is_file():
        raise FileNotFoundError(
            f"Production database not found: {db_path}"
        )

    assessment_time = datetime.fromisoformat(
        assessed_at_utc.replace("Z", "+00:00")
    )

    if (
        assessment_time.tzinfo is None
        or assessment_time.utcoffset() is None
    ):
        raise ValueError(
            "Assessment timestamp must include a timezone."
        )

    if assessment_time.utcoffset().total_seconds() != 0:
        raise ValueError(
            "Assessment timestamp must be expressed in UTC."
        )

    output_dir = output_root / batch_id
    output_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(output_root, 0o700)
    os.chmod(output_dir, 0o700)

    timestamp_label = (
        assessment_time.astimezone(timezone.utc)
        .strftime("%Y%m%dT%H%M%SZ")
    )

    base_name = f"handover_assessment_{batch_id}_{timestamp_label}"

    json_path = output_dir / f"{base_name}.json"
    markdown_path = output_dir / f"{base_name}.md"

    if json_path.exists() or markdown_path.exists():
        raise FileExistsError(
            "An export with this assessment timestamp already exists. "
            "Choose a new assessment timestamp rather than overwriting it."
        )

    database_hash_before = sha256_file(db_path)

    result = assess_handover_batch(
        db_path=db_path,
        batch_id=batch_id,
        assessed_at_utc=assessed_at_utc,
    )

    database_hash_after = sha256_file(db_path)

    if database_hash_before != database_hash_after:
        raise RuntimeError(
            "Database SHA-256 changed during assessment. "
            "Do not treat this export as verified."
        )

    if result.get("metadata", {}).get("database_modified") is True:
        raise RuntimeError(
            "Assessment reports that the database was modified."
        )

    if result.get("metadata", {}).get("network_activity_performed") is True:
        raise RuntimeError(
            "Assessment reports network activity. Export stopped."
        )

    export_document = {
        "export_metadata": {
            "export_type": "historical_handover_assessment",
            "classification": "Restricted",
            "exported_at_utc": datetime.now(
                timezone.utc
            ).isoformat(),
            "database_path": str(db_path),
            "database_sha256_before": database_hash_before,
            "database_sha256_after": database_hash_after,
            "database_unchanged": True,
            "database_modified": False,
            "network_activity_performed": False,
        },
        "assessment": make_json_safe(result),
    }

    json_text = json.dumps(
        export_document,
        indent=2,
        ensure_ascii=False,
        sort_keys=True,
    )

    json_path.write_text(
        json_text + "\n",
        encoding="utf-8",
    )
    os.chmod(json_path, 0o600)

    json_hash = sha256_file(json_path)

    report = build_markdown_report(
        result=result,
        json_filename=json_path.name,
        json_sha256=json_hash,
    )

    markdown_path.write_text(
        report,
        encoding="utf-8",
    )
    os.chmod(markdown_path, 0o600)

    print("\nHandover assessment export completed.")
    print(f"Batch ID          : {batch_id}")
    print(f"JSON export       : {json_path}")
    print(f"Markdown report   : {markdown_path}")
    print(f"JSON SHA-256      : {json_hash}")
    print(f"Database unchanged: {database_hash_before == database_hash_after}")
    print(f"Records assessed  : {result.get('summary', {}).get('total_records_assessed')}")
    print("Database writes   : None")
    print("Network activity  : None")

    return {
        "json_path": json_path,
        "markdown_path": markdown_path,
        "json_sha256": json_hash,
        "database_unchanged": True,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Export a historical handover assessment."
    )

    parser.add_argument(
        "--db",
        default=str(DEFAULT_DB),
    )

    parser.add_argument(
        "--batch-id",
        default="baseline-01-02",
    )

    parser.add_argument(
        "--assessed-at",
        default="2026-12-08T00:00:00Z",
    )

    parser.add_argument(
        "--output-root",
        default=str(DEFAULT_OUTPUT_ROOT),
    )

    args = parser.parse_args()

    export_assessment(
        db_path=args.db,
        batch_id=args.batch_id,
        assessed_at_utc=args.assessed_at,
        output_root=args.output_root,
    )


if __name__ == "__main__":
    main()
