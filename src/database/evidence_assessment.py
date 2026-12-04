
import sqlite3
from pathlib import Path

from src.database.confidence import get_confidence_report
from src.database.freshness import get_observation_freshness

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DB_PATH = PROJECT_ROOT / "data" / "processed" / "evidence.db"

def get_combined_evidence_assessment(db_path=DB_PATH):
    """
    Combine confidence and freshness assessments for each observation.

    This function only reads from the database.
    It does not modify existing evidence records.
    """

    # Retrieve the two existing assessment reports.
    freshness_results = get_observation_freshness(db_path)
    confidence_results = get_confidence_report(db_path)

    # Index confidence results by observation ID.
    confidence_by_id = {
        item["observation_id"]: item
        for item in confidence_results
    }

    combined_results = []

    for freshness_record in freshness_results:

        observation_id = freshness_record["observation_id"]

        # Start with the freshness information.
        combined_record = dict(freshness_record)

        # Find the matching confidence assessment.
        confidence_record = confidence_by_id.get(observation_id)

        if confidence_record is not None:

            # Add confidence fields without overwriting
            # the common observation information.
            combined_record.update({
            "confidence_score":
                confidence_record["confidence_score"],

            "assessment_type":
                confidence_record["assessment_type"],

            "confidence_reasons":
                confidence_record["reasons"],

            "raw_file_sha256":
                confidence_record["raw_file_sha256"]
            })

            combined_record["confidence_status"] = "assessed"

        else:

            combined_record.update({
                "confidence_score": None,
                "assessment_type": None,
                "confidence_reasons": [],
                "confidence_status": "unavailable"
            })

        combined_results.append(combined_record)

    return combined_results

def main():

    results = get_combined_evidence_assessment()

    print("\nCOMBINED EVIDENCE ASSESSMENT REPORT")
    print("=" * 90)

    if not results:
        print("No observations found.")
        return

    for item in results:

        print(f"\nObservation ID : {item['observation_id']}")
        print(f"Asset IP       : {item['ip_address']}")
        print(f"Source         : {item['source_name']}")
        print(f"Evidence Type  : {item['observation_type']}")

        print(f"\nConfidence     : {item['confidence_score']}")
        print(f"Confidence Type: {item['assessment_type']}")
        print(f"Confidence Status: {item['confidence_status']}")

        print(f"\nEvidence Age   : {item['age_days']} days")
        print(f"Freshness      : {item['freshness_status']}")

        print("\nConfidence Reasons:")

        for reason in item["confidence_reasons"]:
            print(f"  - {reason}")

        print("-" * 90)

if __name__ == "__main__":
    main()