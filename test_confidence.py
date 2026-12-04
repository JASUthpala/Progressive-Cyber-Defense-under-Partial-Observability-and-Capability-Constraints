import unittest
import tempfile
import hashlib

import shutil
import sqlite3

from unittest.mock import patch

from src.database.confidence import (
    assess_confidence,
    get_confidence_report,
    calculate_file_hash
)

from src.parsers.openvas_xml_parser import (
    DB_FILE,
    parse_openvas_xml,
    store_evidence_in_database
)

from pathlib import Path

from src.database.confidence import assess_confidence


class TestConfidence(unittest.TestCase):

    def setUp(self):

        self.temp_file = tempfile.NamedTemporaryFile(
            delete=False
        )

        self.temp_file.write(b"Test Nmap evidence")
        self.temp_file.close()

        self.file_path = self.temp_file.name

        with open(self.file_path, "rb") as file:
            self.file_hash = hashlib.sha256(
                file.read()
            ).hexdigest()

        self.valid_evidence = {
            "validation_status": "validated",
            "raw_file_path": self.file_path,
            "raw_file_sha256": self.file_hash,
            "observed_at": "2026-11-30T07:27:14+00:00",
            "source_name": "Nmap",
            "notes": ""
        }

    def tearDown(self):

        Path(self.file_path).unlink(missing_ok=True)

    def test_valid_evidence(self):

        result = assess_confidence(self.valid_evidence)

        self.assertEqual(result["confidence_score"], 1.0)

    def test_hash_mismatch(self):

        evidence = self.valid_evidence.copy()

        evidence["raw_file_sha256"] = "incorrect_hash"

        result = assess_confidence(evidence)

        self.assertLess(
            result["confidence_score"], 1.0
        )

    def test_synthetic_evidence(self):

        evidence = self.valid_evidence.copy()

        evidence["notes"] = "Synthetic sample report"

        result = assess_confidence(evidence)

        self.assertLess(
            result["confidence_score"], 1.0
        )

    def test_synthetic_openvas_evidence(self):

        evidence = self.valid_evidence.copy()

        evidence["source_name"] = "OpenVAS"

        evidence["notes"] = (
            "Synthetic sample OpenVAS report. "
            "Findings are test data, not verified vulnerabilities."
        )

        evidence["validation_status"] = "unverified"

        result = assess_confidence(evidence)

        self.assertEqual(
            result["confidence_score"], 0.5
        )

        self.assertIn(
            "Synthetic sample evidence",
            result["reasons"]
        )

    def test_invalid_timestamp(self):

        evidence = self.valid_evidence.copy()

        evidence["observed_at"] = "invalid_timestamp"

        result = assess_confidence(evidence)

        self.assertLess(
            result["confidence_score"], 1.0
        )


class TestOpenVASConfidenceIntegration(unittest.TestCase):

    def setUp(self):

        self.temp_dir = tempfile.TemporaryDirectory()

        self.test_db = Path(self.temp_dir.name) / "test_evidence.db"

        # Copy the production database.
        shutil.copyfile(DB_FILE, self.test_db)

        # Use a temporary database for OpenVAS imports.
        self.db_patch = patch(
            "src.parsers.openvas_xml_parser.DB_FILE",
            self.test_db
        )

        self.db_patch.start()

        # Keep the original fixture untouched.
        source_file = Path(
            "data/sample/openvas/multi_host_openvas.xml"
        )

        # Create a temporary sample directory.
        sample_dir = Path(self.temp_dir.name) / "sample"
        sample_dir.mkdir()

        self.multi_host_file = sample_dir / "multi_host_openvas.xml"

        shutil.copyfile(
            source_file,
            self.multi_host_file
)

        # Parse the actual multi-host XML fixture.
        self.evidence_records = parse_openvas_xml(
            self.multi_host_file
        )

        # Import both hosts into the temporary database.
        for evidence in self.evidence_records:

            store_evidence_in_database(
                evidence,
                self.multi_host_file
            )

        self.expected_hash = calculate_file_hash(
            self.multi_host_file
        )

    def tearDown(self):

        self.db_patch.stop()

        self.temp_dir.cleanup()

    def get_openvas_assessments(self):

        results = get_confidence_report(self.test_db)

        return [
            item for item in results
            if (
                item["source_name"] == "OpenVAS"
                and item["raw_file_sha256"] == self.expected_hash
            )
        ]

    def test_both_hosts_receive_confidence_assessments(self):

        results = self.get_openvas_assessments()

        self.assertEqual(len(results), 2)

        host_ips = {
            item["ip_address"] for item in results
        }

        self.assertEqual(
            host_ips,
            {"192.248.93.5", "192.248.93.6"}
        )

        for item in results:

            self.assertEqual(
                item["confidence_score"],
                0.50
            )

            self.assertEqual(
                item["assessment_type"],
                "provisional_rule_based"
            )

    def test_synthetic_evidence_penalty_for_both_hosts(self):

        results = self.get_openvas_assessments()

        self.assertEqual(len(results), 2)

        for item in results:

            self.assertIn(
                "Synthetic sample evidence",
                item["reasons"]
            )

            self.assertLess(
                item["confidence_score"],
                0.80
            )

    def test_modified_xml_file_detects_hash_mismatch(self):

        original_results = self.get_openvas_assessments()

        self.assertEqual(len(original_results), 2)

        original_scores = {
            item["ip_address"]: item["confidence_score"]
            for item in original_results
        }

        # Modify the original evidence file.
        with open(self.multi_host_file, "ab") as file:

            file.write(b"\n")

        modified_results = self.get_openvas_assessments()

        self.assertEqual(len(modified_results), 2)

        for item in modified_results:

            self.assertIn(
                "Original evidence file hash mismatch",
                item["reasons"]
            )

            self.assertLess(
                item["confidence_score"],
                original_scores[item["ip_address"]]
            )

    def test_duplicate_import_preserves_confidence_results(self):

        before = self.get_openvas_assessments()

        before_scores = {
            item["ip_address"]: (
                item["confidence_score"],
                item["reasons"]
            )
            for item in before
        }

        # Import the same report again.
        duplicate_results = []

        for evidence in self.evidence_records:

            result = store_evidence_in_database(
                evidence,
                self.multi_host_file
            )

            duplicate_results.append(result)

        self.assertEqual(
            [result["status"] for result in duplicate_results],
            ["duplicate", "duplicate"]
        )

        after = self.get_openvas_assessments()

        after_scores = {
            item["ip_address"]: (
                item["confidence_score"],
                item["reasons"]
            )
            for item in after
        }

        self.assertEqual(before_scores, after_scores)

        self.assertEqual(len(after), 2)

if __name__ == "__main__":
    unittest.main()