
"""Read-only integration tests for the historical handover assessment."""

import hashlib
import unittest
from pathlib import Path

from src.database.handover_assessment import assess_handover_batch


DB_PATH = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "processed"
    / "evidence_production.db"
)

ASSESSMENT_TIME = "2026-12-08T00:00:00Z"


def sha256(path):
    digest = hashlib.sha256()

    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


@unittest.skipUnless(DB_PATH.is_file(), "Production database unavailable")
class TestHandoverAssessment(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.result = assess_handover_batch(
            db_path=DB_PATH,
            batch_id="baseline-01-02",
            assessed_at_utc=ASSESSMENT_TIME,
        )

    def test_all_442_records_are_assessed(self):
        self.assertEqual(
            self.result["summary"]["total_records_assessed"],
            442,
        )

    def test_all_85_findings_have_linked_evidence_types(self):
        findings = [
            record for record in self.result["records"]
            if record["record_type"] == "security-observations-register"
        ]

        self.assertEqual(len(findings), 85)

        for finding in findings:
            self.assertTrue(
                finding["freshness"].get("linked_evidence_type")
            )

    def test_findings_use_their_own_observation_timestamps(self):
        findings = [
            record for record in self.result["records"]
            if record["record_type"] == "security-observations-register"
        ]

        for finding in findings:
            self.assertEqual(
                finding["freshness"]["observation_timestamp_source"],
                "Security finding's own observed_at field",
            )

    def test_software_components_are_not_assessed(self):
        components = [
            record for record in self.result["records"]
            if record["record_type"] == "software-component-inventory"
        ]

        self.assertEqual(len(components), 33)

        for component in components:
            self.assertIsNone(
                component["freshness"]["policy_category"]
            )
            self.assertEqual(
                component["freshness"]["calculated_freshness_status"],
                "Not assessed",
            )

    def test_date_only_precision_is_preserved(self):
        quality_records = [
            record for record in self.result["records"]
            if record["record_type"] == "evidence-quality-inventory"
        ]

        date_only = [
            record for record in quality_records
            if record["quality"]["timestamp_quality"] == "Date only"
        ]

        self.assertEqual(len(date_only), 3)

    def test_unknown_timestamps_are_not_filled_from_update_time(self):
        quality_records = [
            record for record in self.result["records"]
            if record["record_type"] == "evidence-quality-inventory"
        ]

        unknown = [
            record for record in quality_records
            if record["quality"]["timestamp_quality"] == "Unknown"
        ]

        self.assertEqual(len(unknown), 63)

        for record in unknown:
            self.assertIsNone(
                record["freshness"]["observation_timestamp_utc"]
            )
            self.assertEqual(
                record["freshness"]["calculated_freshness_status"],
                "Unknown",
            )

    def test_source_statuses_are_preserved(self):
        for record in self.result["records"]:
            self.assertIn(
                "source_validation_status",
                record["quality"],
            )
            self.assertIn(
                "source_freshness_status",
                record["freshness"],
            )

    def test_database_is_not_modified(self):
        before = sha256(DB_PATH)

        assess_handover_batch(
            db_path=DB_PATH,
            batch_id="baseline-01-02",
            assessed_at_utc=ASSESSMENT_TIME,
        )

        after = sha256(DB_PATH)

        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
