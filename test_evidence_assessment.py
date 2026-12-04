
import shutil
import sqlite3
import tempfile
import unittest

from pathlib import Path

from src.database.evidence_assessment import (
    get_combined_evidence_assessment
)

from src.database.confidence import get_confidence_report
from src.database.freshness import get_observation_freshness

from src.parsers.openvas_xml_parser import DB_FILE

class TestCombinedEvidenceAssessment(unittest.TestCase):

    def setUp(self):

        # Create an isolated temporary database.
        self.temp_dir = tempfile.TemporaryDirectory()

        self.test_db = Path(self.temp_dir.name) / "test_evidence.db"

        # Copy production database without modifying it.
        shutil.copyfile(DB_FILE, self.test_db)

    def tearDown(self):

        self.temp_dir.cleanup()

    def get_database_counts(self):

        connection = sqlite3.connect(self.test_db)

        try:
            tables = [
                "assets",
                "evidence_sources",
                "observations",
                "services",
                "vulnerabilities",
                "monitoring_events"
            ]

            counts = {}

            for table in tables:
                counts[table] = connection.execute(
                    f"SELECT COUNT(*) FROM {table}"
                ).fetchone()[0]

            return counts

        finally:
            connection.close()

    def test_all_observations_receive_combined_assessments(self):

        results = get_combined_evidence_assessment(self.test_db)

        self.assertGreater(len(results), 0)

        for item in results:

            self.assertIn("observation_id", item)
            self.assertIn("confidence_score", item)
            self.assertIn("freshness_status", item)
            self.assertIn("age_days", item)
            self.assertIn("confidence_reasons", item)

            self.assertEqual(
                item["confidence_status"],
                "assessed"
            )

            self.assertIsNotNone(item["confidence_score"])
            self.assertIsNotNone(item["freshness_status"])

    def test_confidence_and_freshness_match_original_modules(self):

        combined = get_combined_evidence_assessment(self.test_db)

        confidence = get_confidence_report(self.test_db)

        freshness = get_observation_freshness(self.test_db)

        confidence_by_id = {
            item["observation_id"]: item
            for item in confidence
        }

        freshness_by_id = {
            item["observation_id"]: item
            for item in freshness
        }

        self.assertEqual(len(combined), len(confidence))
        self.assertEqual(len(combined), len(freshness))

        for item in combined:

            observation_id = item["observation_id"]

            original_confidence = confidence_by_id[observation_id]
            original_freshness = freshness_by_id[observation_id]

            self.assertEqual(
                item["confidence_score"],
                original_confidence["confidence_score"]
            )

            self.assertEqual(
                item["confidence_reasons"],
                original_confidence["reasons"]
            )

            self.assertEqual(
                item["freshness_status"],
                original_freshness["freshness_status"]
            )

            self.assertEqual(
                item["age_days"],
                original_freshness["age_days"]
            )

    def test_observation_ids_are_unique(self):

        results = get_combined_evidence_assessment(self.test_db)

        observation_ids = [
            item["observation_id"]
            for item in results
        ]

        self.assertEqual(
            len(observation_ids),
            len(set(observation_ids))
        )

    def test_database_remains_unchanged(self):

        before = self.get_database_counts()

        get_combined_evidence_assessment(self.test_db)

        after = self.get_database_counts()

        self.assertEqual(before, after)

if __name__ == "__main__":
    unittest.main()