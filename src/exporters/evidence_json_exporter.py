
import json
from datetime import datetime, timezone
from pathlib import Path

from src.database.evidence_assessment import (
    get_combined_evidence_assessment
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DB_PATH = PROJECT_ROOT / "data" / "processed" / "evidence.db"

DEFAULT_EXPORT_PATH = (
    PROJECT_ROOT / "data" / "processed" / "evidence_assessment.json"
)

def export_evidence_assessment(
    output_path=DEFAULT_EXPORT_PATH,
    db_path=DB_PATH
):
    """
    Export combined confidence and freshness assessments to JSON.

    The database is only read. The JSON file is created separately.
    """

    # Retrieve combined assessment results.
    assessments = get_combined_evidence_assessment(db_path)

    exported_records = []

    for item in assessments:

        record = {
            "observation_id": item["observation_id"],
            "asset_ip": item["ip_address"],
            "source": item["source_name"],
            "evidence_type": item["observation_type"],
            "observed_at": item["observed_at"],

            "confidence": {
                "score": item["confidence_score"],
                "assessment_type": item["assessment_type"],
                "status": item["confidence_status"],
                "reasons": item["confidence_reasons"]
            },

            "freshness": {
                "status": item["freshness_status"],
                "age_days": item["age_days"]
            },

            "validation_status": item["validation_status"],
            "raw_file_sha256": item.get("raw_file_sha256")
        }

        exported_records.append(record)

    # Build the complete JSON document.
    export_data = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "record_count": len(exported_records),
        "assessments": exported_records
    }

    # Create the output directory if it does not exist.
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Write the JSON file.
    with output_path.open("w", encoding="utf-8") as json_file:
        json.dump(
            export_data,
            json_file,
            indent=4,
            ensure_ascii=False
        )

    print("Evidence assessment JSON export completed.")
    print(f"Output file : {output_path}")
    print(f"Records     : {len(exported_records)}")

    return output_path

def main():
    export_evidence_assessment()

if __name__ == "__main__":
    main()