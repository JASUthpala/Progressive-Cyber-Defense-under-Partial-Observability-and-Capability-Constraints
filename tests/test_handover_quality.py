
import unittest

from src.database.handover_quality import (
    assess_timestamp_quality,
    assess_file_integrity,
    assess_provenance,
    interpret_source_validation,
    assess_handover_record_quality,
)


class TestHandoverQuality(unittest.TestCase):

    def test_exact_timestamp(self):
        result = assess_timestamp_quality(
            "2026-12-04T10:30:00Z",
            "Exact",
        )
        self.assertEqual(result["timestamp_quality"], "Exact")

    def test_date_only_timestamp(self):
        result = assess_timestamp_quality(
            "2026-11-30",
            "Date only",
        )
        self.assertEqual(result["timestamp_quality"], "Date only")

    def test_unknown_timestamp(self):
        result = assess_timestamp_quality(None, "Unknown")
        self.assertEqual(result["timestamp_quality"], "Unknown")

    def test_missing_timestamp(self):
        result = assess_timestamp_quality(None, None)
        self.assertEqual(result["timestamp_quality"], "Missing")

    def test_unspecified_precision(self):
        result = assess_timestamp_quality(
            "2026-12-04T10:30:00Z",
            None,
        )
        self.assertEqual(
            result["timestamp_quality"],
            "Precision unspecified",
        )

    def test_invalid_timestamp(self):
        result = assess_timestamp_quality(
            "not-a-timestamp",
            None,
        )
        self.assertEqual(
            result["timestamp_quality"],
            "Invalid timestamp",
        )

    def test_exact_precision_with_date_only_value_is_invalid(self):
        result = assess_timestamp_quality(
            "2026-11-30",
            "Exact",
        )
        self.assertEqual(
            result["timestamp_quality"],
            "Invalid timestamp",
        )

    def test_verified_file_integrity(self):
        result = assess_file_integrity({
            "integrity_status": "VERIFIED",
            "expected_sha256": "abc123",
            "actual_sha256": "abc123",
        })

        self.assertEqual(
            result["integrity_interpretation"],
            "Hash verified against declared value",
        )
        self.assertTrue(result["hash_values_match"])

    def test_hash_mismatch_is_reported(self):
        result = assess_file_integrity({
            "integrity_status": "VERIFIED",
            "expected_sha256": "abc123",
            "actual_sha256": "def456",
        })

        self.assertFalse(result["hash_values_match"])

    def test_not_self_declared_is_not_verified(self):
        result = assess_file_integrity({
            "integrity_status": "NOT_SELF_DECLARED",
            "expected_sha256": None,
            "actual_sha256": "abc123",
        })

        self.assertEqual(
            result["integrity_interpretation"],
            "Source hash not self-declared",
        )

    def test_missing_integrity_information(self):
        result = assess_file_integrity(None)

        self.assertEqual(
            result["integrity_interpretation"],
            "Integrity status unavailable",
        )
        self.assertIsNone(result["hash_values_match"])

    def test_complete_provenance(self):
        result = assess_provenance(
            {"file_id": 5},
            {
                "relative_path": "services/service-inventory.csv",
                "original_source_path": "source/services.csv",
            },
        )

        self.assertEqual(
            result["provenance_status"],
            "Traceable to imported file",
        )

    def test_incomplete_provenance(self):
        result = assess_provenance(
            {"file_id": 5},
            {"relative_path": None},
        )

        self.assertEqual(
            result["provenance_status"],
            "File reference present; path unavailable",
        )

    def test_missing_provenance(self):
        result = assess_provenance({}, None)

        self.assertEqual(
            result["provenance_status"],
            "File reference unavailable",
        )

    def test_pending_source_validation(self):
        result = interpret_source_validation("Pending")

        self.assertEqual(
            result["source_validation_interpretation"],
            "Pending",
        )
        self.assertFalse(result["independently_validated"])

    def test_administrator_review_pending(self):
        result = interpret_source_validation(
            "Administrator review pending"
        )

        self.assertEqual(
            result["source_validation_interpretation"],
            "Administrator review pending",
        )

    def test_null_source_validation(self):
        result = interpret_source_validation(None)

        self.assertEqual(
            result["source_validation_interpretation"],
            "Not supplied",
        )

    def test_combined_record_assessment(self):
        record = {
            "batch_id": "baseline-01-02",
            "record_id": 10,
            "record_type": "evidence-quality-inventory",
            "record_key": "OBS-TEST-001",
            "file_id": 2,
            "asset_ref": "UWU-001",
            "ip_address": "192.248.93.5",
            "port": None,
            "observed_at": "2026-12-04T10:30:00Z",
            "timestamp_precision": None,
            "validation_status": "Administrator review pending",
            "evidence_confidence_raw": "10",
            "raw_record_json": (
                '{"Timestamp_Precision": null, '
                '"Timestamp_Source": "Original source"}'
            ),
        }

        file_info = {
            "relative_path": "findings/example.csv",
            "original_source_path": "source/example.csv",
            "integrity_status": "VERIFIED",
            "expected_sha256": "abc123",
            "actual_sha256": "abc123",
        }

        result = assess_handover_record_quality(
            record,
            file_info,
        )

        self.assertEqual(
            result["timestamp_quality"],
            "Precision unspecified",
        )
        self.assertEqual(
            result["source_integrity_status"],
            "VERIFIED",
        )
        self.assertEqual(
            result["provenance_status"],
            "Traceable to imported file",
        )
        self.assertEqual(
            result["source_validation_status"],
            "Administrator review pending",
        )
        self.assertFalse(result["independently_validated"])

        # Raw confidence must not be converted into a score.
        self.assertEqual(result["evidence_confidence_raw"], "10")

        self.assertEqual(
            result["record_key"],
            "OBS-TEST-001",
        )

    def test_combined_assessment_preserves_source_values(self):
        record = {
            "batch_id": "baseline-01-02",
            "record_type": "service-inventory",
            "record_key": "SERVICE-001",
            "file_id": 3,
            "observed_at": None,
            "timestamp_precision": None,
            "validation_status": "Pending",
            "evidence_confidence_raw": "3",
            "raw_record_json": "{}",
        }

        result = assess_handover_record_quality(record, {})

        self.assertEqual(result["evidence_confidence_raw"], "3")
        self.assertEqual(result["source_validation_status"], "Pending")
        self.assertEqual(result["timestamp_quality"], "Missing")
        self.assertEqual(
            result["provenance_status"],
            "File reference present; path unavailable",
        )

    def test_invalid_raw_json_does_not_crash(self):
        record = {
            "record_type": "test",
            "record_key": "TEST-001",
            "raw_record_json": "{invalid json",
        }

        result = assess_handover_record_quality(record, {})

        self.assertEqual(
            result["raw_timestamp_precision"],
            None,
        )


if __name__ == "__main__":
    unittest.main()
