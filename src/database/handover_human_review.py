"""Create a human-review register from an existing handover prioritization export.

This module:
- Reads the existing prioritization JSON.
- Validates its batch, provenance, record counts, and identifiers.
- Preserves all original prioritization fields.
- Adds blank human-review fields.
- Writes a new restricted CSV without modifying the database or source reports.
"""

import csv
import hashlib
import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_INPUT_PATH = (
    PROJECT_ROOT
    / "data/restricted/handover_assessments/baseline-01-02"
    / "prioritized_review_baseline-01-02.json"
)

DEFAULT_OUTPUT_PATH = (
    PROJECT_ROOT
    / "data/restricted/handover_assessments/baseline-01-02"
    / "human_review_register_baseline-01-02.csv"
)

EXPECTED_BATCH_ID = "baseline-01-02"
EXPECTED_CLASSIFICATION = "Restricted"
EXPECTED_ITEM_COUNT = 248

EXPECTED_ITEM_TYPES = {
    "evidence_action": 52,
    "security_finding": 85,
    "evidence_gap": 111,
}

HUMAN_REVIEW_FIELDS = [
    "assigned_reviewer",
    "reviewer_role",
    "review_status",
    "review_decision",
    "administrator_validation_status",
    "review_comments",
    "supporting_evidence_reference",
    "authorization_reference",
    "review_date_utc",
]


def sha256_file(path):
    """Return the SHA-256 hash of a file."""
    digest = hashlib.sha256()

    with Path(path).open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


def load_prioritization(path):
    """Load the existing prioritization JSON."""
    path = Path(path)

    if not path.is_file():
        raise FileNotFoundError(
            f"Prioritization JSON not found: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict):
        raise ValueError("Prioritization JSON must contain an object.")

    return data


def validate_prioritization(data):
    """Validate provenance, expected records, and unique identifiers."""

    metadata = data.get("export_metadata")
    summary = data.get("summary")
    items = data.get("review_items")

    if not isinstance(metadata, dict):
        raise ValueError("Missing or invalid export_metadata.")

    if not isinstance(summary, dict):
        raise ValueError("Missing or invalid summary.")

    if not isinstance(items, list):
        raise ValueError("Missing or invalid review_items.")

    if metadata.get("batch_id") != EXPECTED_BATCH_ID:
        raise ValueError("Unexpected handover batch ID.")

    if metadata.get("classification") != EXPECTED_CLASSIFICATION:
        raise ValueError("The source is not marked Restricted.")

    if metadata.get("database_unchanged") is not True:
        raise ValueError(
            "Source export does not confirm an unchanged database."
        )

    if metadata.get("network_activity_performed") is not False:
        raise ValueError(
            "Source export does not confirm that no network activity "
            "was performed."
        )

    if len(items) != EXPECTED_ITEM_COUNT:
        raise ValueError(
            f"Expected {EXPECTED_ITEM_COUNT} review items; "
            f"found {len(items)}."
        )

    if summary.get("total_review_items") != EXPECTED_ITEM_COUNT:
        raise ValueError("Summary total does not match expected item count.")

    actual_item_counts = Counter(
        item.get("item_type")
        for item in items
        if isinstance(item, dict)
    )

    if dict(actual_item_counts) != EXPECTED_ITEM_TYPES:
        raise ValueError(
            "Unexpected item-type counts: "
            f"{dict(actual_item_counts)}"
        )

    if any(not isinstance(item, dict) for item in items):
        raise ValueError("Every review item must be a JSON object.")

    expected_keys = set(items[0].keys())

    for index, item in enumerate(items, start=1):
        if set(item.keys()) != expected_keys:
            raise ValueError(
                f"Review item {index} has a different field structure."
            )

    record_ids = [str(item.get("record_id", "")) for item in items]
    record_keys = [str(item.get("record_key", "")) for item in items]

    if any(not value for value in record_ids):
        raise ValueError("A review item has a missing record_id.")

    if any(not value for value in record_keys):
        raise ValueError("A review item has a missing record_key.")

    if len(record_ids) != len(set(record_ids)):
        raise ValueError("Duplicate record_id values were found.")

    if len(record_keys) != len(set(record_keys)):
        raise ValueError("Duplicate record_key values were found.")

    if summary.get("item_type_counts") != EXPECTED_ITEM_TYPES:
        raise ValueError("Summary item_type_counts do not match the records.")

    return items


def csv_value(value):
    """Convert JSON values into readable CSV cell values."""

    if value is None:
        return ""

    if isinstance(value, list):
        return ";".join(str(item) for item in value)

    if isinstance(value, dict):
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
        )

    if isinstance(value, bool):
        return str(value).lower()

    return str(value)


def build_register_rows(items):
    """Preserve original fields and append empty human-review fields."""

    rows = []

    for item in items:
        row = {
            key: csv_value(value)
            for key, value in item.items()
        }

        for field in HUMAN_REVIEW_FIELDS:
            row[field] = ""

        rows.append(row)

    return rows


def create_human_review_register(
    input_path=DEFAULT_INPUT_PATH,
    output_path=DEFAULT_OUTPUT_PATH,
):
    """Create the CSV without overwriting an existing register."""

    input_path = Path(input_path)
    output_path = Path(output_path)

    data = load_prioritization(input_path)
    items = validate_prioritization(data)
    rows = build_register_rows(items)

    original_fields = list(items[0].keys())
    fieldnames = original_fields + HUMAN_REVIEW_FIELDS

    output_path.parent.mkdir(parents=True, exist_ok=True)

    # O_EXCL prevents overwriting an existing register.
    # Mode 0o600 restricts access to the file owner.
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    file_descriptor = os.open(output_path, flags, 0o600)

    try:
        with os.fdopen(
            file_descriptor,
            "w",
            encoding="utf-8-sig",
            newline="",
        ) as file:
            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames,
                extrasaction="raise",
            )

            writer.writeheader()
            writer.writerows(rows)

            file.flush()
            os.fsync(file.fileno())

    except Exception:
        if output_path.exists():
            output_path.unlink()
        raise

    return {
        "output_path": str(output_path.resolve()),
        "source_path": str(input_path.resolve()),
        "source_sha256": sha256_file(input_path),
        "output_sha256": sha256_file(output_path),
        "batch_id": EXPECTED_BATCH_ID,
        "classification": EXPECTED_CLASSIFICATION,
        "record_count": len(rows),
        "item_type_counts": dict(
            Counter(item["item_type"] for item in items)
        ),
        "human_review_fields": HUMAN_REVIEW_FIELDS,
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "database_modified": False,
        "network_activity_performed": False,
    }


def main():
    result = create_human_review_register()

    print("\nHuman review register created successfully.")
    print("---------------------------------------------")
    print("Output:", result["output_path"])
    print("Records:", result["record_count"])
    print("Item types:", result["item_type_counts"])
    print("Classification:", result["classification"])
    print("Output SHA-256:", result["output_sha256"])
    print("Database modified:", result["database_modified"])
    print("Network activity:", result["network_activity_performed"])
    print("\nHuman-review fields:")
    for field in result["human_review_fields"]:
        print(" -", field)


if __name__ == "__main__":
    main()