import hashlib
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from src.parsers.openvas_xml_parser import DB_FILE
from src.exporters.evidence_json_exporter import (
    export_evidence_assessment
)

class TestEvidenceJSONExport(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.test_db = Path(self.temp_dir.name) / "evidence.db"
        self.output_file = (
            Path(self.temp_dir.name) / "evidence_assessment.json"
        )

        # Work with a copy of the database.
        shutil.copy2(DB_FILE, self.test_db)

    def tearDown(self):
        self.temp_dir.cleanup()

    def export_and_load(self):
        export_evidence_assessment(
            output_path=self.output_file,
            db_path=self.test_db
        )

        with self.output_file.open("r", encoding="utf-8") as file:
            return json.load(file)

    def test_json_export_is_valid(self):
        data = self.export_and_load()

        self.assertIsInstance(data, dict)
        self.assertIn("assessments", data)
        self.assertIsInstance(data["assessments"], list)

    def test_record_count_matches_exported_records(self):
        data = self.export_and_load()

        self.assertEqual(
            data["record_count"],
            len(data["assessments"])
        )

    def test_all_required_fields_are_exported(self):
        data = self.export_and_load()

        self.assertGreater(len(data["assessments"]), 0)

        required_fields = {
            "observation_id",
            "asset_ip",
            "source",
            "evidence_type",
            "observed_at",
            "confidence",
            "freshness",
            "validation_status",
            "raw_file_sha256"
        }

        for record in data["assessments"]:
            self.assertTrue(
                required_fields.issubset(record.keys())
            )

            self.assertIn("score", record["confidence"])
            self.assertIn("reasons", record["confidence"])
            self.assertIn("status", record["freshness"])
            self.assertIn("age_days", record["freshness"])

    def test_database_remains_unchanged(self):
        before_hash = hashlib.sha256(
            self.test_db.read_bytes()
        ).hexdigest()

        self.export_and_load()

        after_hash = hashlib.sha256(
            self.test_db.read_bytes()
        ).hexdigest()

        self.assertEqual(before_hash, after_hash)

if __name__ == "__main__":
    unittest.main()