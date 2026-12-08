
"""Tests for historical handover human-review prioritization."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from src.database.handover_prioritization import (
    DEFAULT_ASSESSMENT,
    DEFAULT_DB,
    classify_action,
    classify_finding,
    classify_gap,
    run_prioritization,
)


def sha256_file(path):
    digest = hashlib.sha256()

    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)

    return digest.hexdigest()


class TestFindingClassification(unittest.TestCase):

    def test_potential_concern_requires_administrator_validation(self):
        result = classify_finding({
            "Evidence_Status": "Potential security concern"
        })

        self.assertEqual(
            result["review_queue"],
            "Q2_ADMINISTRATOR_VALIDATION",
        )
        self.assertEqual(
            result["proposed_review_priority"],
            "R2",
        )
        self.assertIn(
            "not a confirmed vulnerability",
            result["review_reason"],
        )

    def test_evidence_gap_is_not_classified_as_vulnerability(self):
        result = classify_finding({
            "Evidence_Status": "Evidence gap"
        })

        self.assertEqual(
            result["review_queue"],
            "Q3_EVIDENCE_COMPLETENESS",
        )

    def test_observed_condition_requires_contextual_review(self):
        result = classify_finding({
            "Evidence_Status": "Observed condition"
        })

        self.assertEqual(
            result["review_queue"],
            "Q4_OBSERVATION_CONTEXT",
        )


class TestGapClassification(unittest.TestCase):

    def test_missing_assessment_information(self):
        result = classify_gap({
            "Gap_Type": "Missing assessment information"
        })

        self.assertEqual(
            result["review_queue"],
            "Q3_EVIDENCE_COMPLETENESS",
        )

    def test_missing_timestamp(self):
        result = classify_gap({
            "Gap_Type": "Missing observation timestamp"
        })

        self.assertEqual(
            result["review_queue"],
            "Q4_TIMESTAMP_RECONCILIATION",
        )

    def test_limited_timestamp_precision(self):
        result = classify_gap({
            "Gap_Type": "Limited timestamp precision"
        })

        self.assertEqual(
            result["review_queue"],
            "Q4_TIMESTAMP_RECONCILIATION",
        )

    def test_evidence_refresh_is_review_only(self):
        result = classify_gap({
            "Gap_Type": "Evidence refresh review"
        })

        self.assertEqual(
            result["review_queue"],
            "Q5_EVIDENCE_REFRESH_REVIEW",
        )
        self.assertIn(
            "separately authorized",
            result["review_reason"],
        )


class TestActionClassification(unittest.TestCase):

    def test_authorization_review_required_is_gated(self):
        result = classify_action({
            "Authorization_Status": "Authorization review required"
        })

        self.assertEqual(
            result["review_queue"],
            "Q1_AUTHORIZATION_GATE",
        )

    def test_offline_review_permitted_remains_offline(self):
        result = classify_action({
            "Authorization_Status": "Offline review permitted"
        })

        self.assertEqual(
            result["review_queue"],
            "Q2_AUTHORIZED_OFFLINE_REVIEW",
        )
        self.assertIn(
            "no live testing",
            result["review_reason"],
        )

    def test_unknown_authorization_is_gated(self):
        result = classify_action({
            "Authorization_Status": None
        })

        self.assertEqual(
            result["review_queue"],
            "Q1_AUTHORIZATION_CLARIFICATION",
        )


@unittest.skipUnless(
    DEFAULT_DB.is_file() and DEFAULT_ASSESSMENT.is_file(),
    "Restricted handover database or assessment JSON unavailable",
)
class TestPrioritizationIntegration(unittest.TestCase):

    def test_complete_prioritization_and_relationships(self):
        before = sha256_file(DEFAULT_DB)

        with tempfile.TemporaryDirectory() as temporary:
            output = run_prioritization(
                db_path=DEFAULT_DB,
                assessment_path=DEFAULT_ASSESSMENT,
                output_dir=Path(temporary),
            )

            after = sha256_file(DEFAULT_DB)

            self.assertEqual(before, after)

            summary = output["summary"]

            self.assertEqual(summary["total_review_items"], 248)

            self.assertEqual(
                summary["item_type_counts"],
                {
                    "security_finding": 85,
                    "evidence_gap": 111,
                    "evidence_action": 52,
                },
            )

            self.assertEqual(
                summary["relationship_counts"],
                {
                    "action_for_gap": 111,
                    "gap_for_finding": 111,
                    "quality_for_finding": 85,
                },
            )

            self.assertEqual(
                summary["authorization_status_counts"],
                {
                    "Authorization review required": 45,
                    "Offline review permitted": 66,
                },
            )

            items = output["review_items"]

            findings = [
                item for item in items
                if item["item_type"] == "security_finding"
            ]

            gaps = [
                item for item in items
                if item["item_type"] == "evidence_gap"
            ]

            actions = [
                item for item in items
                if item["item_type"] == "evidence_action"
            ]

            self.assertEqual(len(findings), 85)
            self.assertEqual(len(gaps), 111)
            self.assertEqual(len(actions), 52)

            for finding in findings:
                self.assertIsNotNone(
                    finding["linked_quality_record_key"]
                )

            for action in actions:
                self.assertIsInstance(
                    action["linked_gap_record_keys"],
                    list,
                )

            for gap in gaps:
                self.assertIsInstance(
                    gap["linked_finding_record_keys"],
                    list,
                )

            self.assertTrue(output["export_metadata"]["database_unchanged"])
            self.assertFalse(output["export_metadata"]["database_modified"])
            self.assertFalse(
                output["export_metadata"]["network_activity_performed"]
            )

    def test_all_three_outputs_are_created(self):
        with tempfile.TemporaryDirectory() as temporary:
            output_dir = Path(temporary)

            run_prioritization(
                db_path=DEFAULT_DB,
                assessment_path=DEFAULT_ASSESSMENT,
                output_dir=output_dir,
            )

            self.assertTrue(
                (output_dir / "prioritized_review_baseline-01-02.json").is_file()
            )
            self.assertTrue(
                (output_dir / "prioritized_action_register_baseline-01-02.csv").is_file()
            )
            self.assertTrue(
                (output_dir / "human_review_report_baseline-01-02.md").is_file()
            )

            with (
                output_dir / "prioritized_review_baseline-01-02.json"
            ).open(encoding="utf-8") as handle:
                document = json.load(handle)

            self.assertEqual(
                document["summary"]["total_review_items"],
                248,
            )


if __name__ == "__main__":
    unittest.main()
