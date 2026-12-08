import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from src.database.handover_freshness import (
    HandoverFreshnessError,
    assess_freshness,
    assess_record_freshness,
    load_freshness_policy,
    resolve_policy_category,
)

TEST_POLICY = {
    "policy_version": "0.1",
    "policy_status": "Experimental",
    "time_standard": "UTC",
    "thresholds_days": {
        "service": {"fresh": 7, "aging": 30},
        "http": {"fresh": 3, "aging": 14},
        "tls": {"fresh": 7, "aging": 30},
        "dns": {"fresh": 7, "aging": 30},
        "system": {"fresh": 30, "aging": 90},
        "patch": {"fresh": 7, "aging": 30},
        "network": {"fresh": 30, "aging": 90},
        "monitoring": {"fresh": 3, "aging": 14},
    },
    "unknown_timestamp_policy": "Unknown",
    "future_timestamp_policy": "Review required",
    "use_file_modification_time": False,
    "use_record_creation_time": False,
}

class TestHandoverFreshness(unittest.TestCase):

    ASSESSMENT_TIME = "2026-12-08T00:00:00+00:00"

    def test_exact_timestamp_is_fresh(self):
        result = assess_freshness(
            observed_at="2026-12-05T00:00:00+00:00",
            category="service",
            policy=TEST_POLICY,
            assessed_at_utc=self.ASSESSMENT_TIME,
            timestamp_precision="Exact",
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Fresh"
        )
        self.assertEqual(result["timestamp_quality"], "Exact")
        self.assertEqual(result["age_days"], 3)

    def test_fresh_boundary_is_inclusive(self):
        result = assess_freshness(
            observed_at="2026-12-01T00:00:00+00:00",
            category="service",
            policy=TEST_POLICY,
            assessed_at_utc=self.ASSESSMENT_TIME,
            timestamp_precision="Exact",
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Fresh"
        )
        self.assertEqual(result["age_days"], 7)

    def test_aging_boundary_is_inclusive(self):
        result = assess_freshness(
            observed_at="2026-11-08T00:00:00+00:00",
            category="service",
            policy=TEST_POLICY,
            assessed_at_utc=self.ASSESSMENT_TIME,
            timestamp_precision="Exact",
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Aging"
        )
        self.assertEqual(result["age_days"], 30)

    def test_old_observation_is_stale(self):
        result = assess_freshness(
            observed_at="2026-10-01T00:00:00+00:00",
            category="service",
            policy=TEST_POLICY,
            assessed_at_utc=self.ASSESSMENT_TIME,
            timestamp_precision="Exact",
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Stale"
        )

    def test_date_only_timestamp(self):
        result = assess_freshness(
            observed_at="2026-11-30",
            category="service",
            policy=TEST_POLICY,
            assessed_at_utc=self.ASSESSMENT_TIME,
            timestamp_precision="Date only",
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Fresh"
        )
        self.assertEqual(result["timestamp_quality"], "Date only")
        self.assertEqual(result["age_days"], 8)
        self.assertIn("calendar dates", result["assessment_note"])

    def test_timestamp_with_unspecified_precision(self):
        result = assess_freshness(
            observed_at="2026-11-30T07:25:53Z",
            category="service",
            policy=TEST_POLICY,
            assessed_at_utc=self.ASSESSMENT_TIME,
            timestamp_precision=None,
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Aging"
        )
        self.assertEqual(
            result["timestamp_quality"], "Precision unspecified"
        )
        self.assertIn("precision metadata is missing", result["assessment_note"])

    def test_missing_timestamp_is_unknown(self):
        result = assess_freshness(
            observed_at=None,
            category="http",
            policy=TEST_POLICY,
            assessed_at_utc=self.ASSESSMENT_TIME,
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Unknown"
        )
        self.assertIsNone(result["age_days"])

    def test_empty_timestamp_is_unknown(self):
        result = assess_freshness(
            observed_at="",
            category="http",
            policy=TEST_POLICY,
            assessed_at_utc=self.ASSESSMENT_TIME,
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Unknown"
        )

    def test_future_timestamp_requires_review(self):
        result = assess_freshness(
            observed_at="2026-12-09T00:00:00+00:00",
            category="service",
            policy=TEST_POLICY,
            assessed_at_utc=self.ASSESSMENT_TIME,
            timestamp_precision="Exact",
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Review required"
        )
        self.assertIsNone(result["age_days"])

    def test_unknown_category_is_not_assessed(self):
        result = assess_freshness(
            observed_at="2026-12-05T00:00:00+00:00",
            category=None,
            policy=TEST_POLICY,
            assessed_at_utc=self.ASSESSMENT_TIME,
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Not assessed"
        )

    def test_unconfigured_category_is_not_assessed(self):
        result = assess_freshness(
            observed_at="2026-12-05T00:00:00+00:00",
            category="unknown-category",
            policy=TEST_POLICY,
            assessed_at_utc=self.ASSESSMENT_TIME,
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Not assessed"
        )

    def test_naive_assessment_time_is_rejected(self):
        with self.assertRaises(ValueError):
            assess_freshness(
                observed_at="2026-12-05T00:00:00+00:00",
                category="service",
                policy=TEST_POLICY,
                assessed_at_utc="2026-12-08T00:00:00",
            )

    def test_naive_observation_timestamp_requires_review(self):
        result = assess_freshness(
            observed_at="2026-12-05T00:00:00",
            category="service",
            policy=TEST_POLICY,
            assessed_at_utc=self.ASSESSMENT_TIME,
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Review required"
        )
        self.assertEqual(result["timestamp_quality"], "Invalid")

    def test_policy_loader(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            policy_path = Path(temp_dir) / "policy.json"
            policy_path.write_text(
                json.dumps(TEST_POLICY),
                encoding="utf-8",
            )

            loaded = load_freshness_policy(policy_path)

            self.assertEqual(loaded["policy_version"], "0.1")
            self.assertEqual(
                loaded["thresholds_days"]["service"]["fresh"], 7
            )

    def test_policy_rejects_file_modification_fallback(self):
        invalid_policy = dict(TEST_POLICY)
        invalid_policy["use_file_modification_time"] = True

        with tempfile.TemporaryDirectory() as temp_dir:
            policy_path = Path(temp_dir) / "policy.json"
            policy_path.write_text(
                json.dumps(invalid_policy),
                encoding="utf-8",
            )

            with self.assertRaises(HandoverFreshnessError):
                load_freshness_policy(policy_path)

    def test_category_mapping(self):
        self.assertEqual(
            resolve_policy_category("service-inventory"),
            "service",
        )
        self.assertEqual(
            resolve_policy_category("http-observations"),
            "http",
        )
        self.assertEqual(
            resolve_policy_category("tls-assessment"),
            "tls",
        )
        self.assertEqual(
            resolve_policy_category("os-inventory"),
            "system",
        )

    def test_gap_records_have_no_policy_category(self):
        self.assertIsNone(
            resolve_policy_category("evidence-gap-register")
        )

    def test_action_records_have_no_policy_category(self):
        self.assertIsNone(
            resolve_policy_category("evidence-action-register")
        )

    def test_record_assessment_preserves_source_freshness(self):
        record = {
            "record_type": "evidence-quality-inventory",
            "record_key": "OBS-EXAMPLE",
            "batch_id": "baseline-01-02",
            "asset_ref": "UWU-001",
            "observed_at": "2026-11-30T07:25:53Z",
            "timestamp_precision": None,
            "freshness_status": "Aging",
            "raw_record_json": json.dumps({
                "Evidence_Type": "service",
                "Timestamp_Precision": "",
            }),
        }

        result = assess_record_freshness(
            record,
            TEST_POLICY,
            self.ASSESSMENT_TIME,
        )

        self.assertEqual(
            result["source_freshness_status"], "Aging"
        )
        self.assertEqual(
            result["calculated_freshness_status"], "Aging"
        )
        self.assertEqual(result["record_key"], "OBS-EXAMPLE")

    def test_service_inventory_uses_scan_start_time(self):
        record = {
            "record_type": "service-inventory",
            "record_key": "service-row-1",
            "batch_id": "baseline-01-02",
            "asset_ref": "UWU-001",
            "observed_at": None,
            "timestamp_precision": None,
            "freshness_status": None,
            "raw_record_json": json.dumps({
                "Scan_Start_UTC": "2026-11-13T09:14:29+00:00",
                "Detection_Confidence": "10",
            }),
        }

        result = assess_record_freshness(
            record,
            TEST_POLICY,
            self.ASSESSMENT_TIME,
        )

        self.assertEqual(result["policy_category"], "service")
        self.assertEqual(
            result["calculated_freshness_status"], "Stale"
        )
        self.assertEqual(
            result["observation_timestamp_utc"],
            "2026-11-13T09:14:29+00:00",
        )

    def test_update_timestamp_is_not_used_as_observation(self):
        record = {
            "record_type": "http-observations",
            "record_key": "http-row-1",
            "batch_id": "baseline-01-02",
            "asset_ref": "UWU-001",
            "observed_at": None,
            "record_updated_at": "2026-12-04T10:43:35+00:00",
            "timestamp_precision": None,
            "freshness_status": None,
            "raw_record_json": json.dumps({
                "Validation_Status": "Preliminary",
            }),
        }

        result = assess_record_freshness(
            record,
            TEST_POLICY,
            self.ASSESSMENT_TIME,
        )

        self.assertEqual(
            result["calculated_freshness_status"], "Unknown"
        )
        self.assertIsNone(result["age_days"])

if __name__ == "__main__":
    unittest.main()