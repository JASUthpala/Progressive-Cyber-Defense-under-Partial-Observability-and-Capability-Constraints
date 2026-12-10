import csv
import json
import tempfile
import unittest
from pathlib import Path

from src.database.handover_human_review import (
    EXPECTED_ITEM_TYPES,
    HUMAN_REVIEW_FIELDS,
    create_human_review_register,
    validate_prioritization,
)


def make_test_data():
    """Build a synthetic 248-item fixture for isolated tests."""

    items = []
    record_id = 1

    for item_type, count in EXPECTED_ITEM_TYPES.items():
        for index in range(count):
            items.append({
                "item_type": item_type,
                "record_id": record_id,
                "record_key": f"TEST-{record_id:04d}",
                "record_type": f"test-{item_type}",
                "review_queue": "TEST_QUEUE",
                "proposed_review_priority": "R3",
                "linked_gap_record_keys": [f"GAP-{index}"],
                "review_reason": "Synthetic test record.",
            })
            record_id += 1

    return {
        "export_metadata": {
            "batch_id": "baseline-01-02",
            "classification": "Restricted",
            "database_unchanged": True,
            "network_activity_performed": False,
        },
        "summary": {
            "total_review_items": 248,
            "item_type_counts": EXPECTED_ITEM_TYPES,
        },
        "review_items": items,
    }


class TestHumanReviewRegister(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.folder = Path(self.temp_dir.name)

        self.input_path = self.folder / "prioritization.json"
        self.output_path = self.folder / "human_review.csv"

        self.data = make_test_data()

        with self.input_path.open("w", encoding="utf-8") as file:
            json.dump(self.data, file)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_valid_source_has_248_items(self):
        items = validate_prioritization(self.data)
        self.assertEqual(len(items), 248)

    def test_register_contains_all_248_items(self):
        result = create_human_review_register(
            self.input_path,
            self.output_path,
        )

        self.assertEqual(result["record_count"], 248)
        self.assertTrue(self.output_path.exists())

        with self.output_path.open(
            encoding="utf-8-sig",
            newline="",
        ) as file:
            rows = list(csv.DictReader(file))

        self.assertEqual(len(rows), 248)

    def test_human_review_fields_start_blank(self):
        create_human_review_register(
            self.input_path,
            self.output_path,
        )

        with self.output_path.open(
            encoding="utf-8-sig",
            newline="",
        ) as file:
            rows = list(csv.DictReader(file))

        for row in rows:
            for field in HUMAN_REVIEW_FIELDS:
                self.assertEqual(row[field], "")

    def test_original_fields_are_preserved(self):
        create_human_review_register(
            self.input_path,
            self.output_path,
        )

        with self.output_path.open(
            encoding="utf-8-sig",
            newline="",
        ) as file:
            rows = list(csv.DictReader(file))

        self.assertEqual(rows[0]["record_key"], "TEST-0001")
        self.assertEqual(rows[0]["review_queue"], "TEST_QUEUE")
        self.assertEqual(
            rows[0]["linked_gap_record_keys"],
            "GAP-0",
        )

    def test_existing_register_is_not_overwritten(self):
        self.output_path.write_text(
            "existing review data",
            encoding="utf-8",
        )

        with self.assertRaises(FileExistsError):
            create_human_review_register(
                self.input_path,
                self.output_path,
            )

        self.assertEqual(
            self.output_path.read_text(encoding="utf-8"),
            "existing review data",
        )

    def test_duplicate_record_id_is_rejected(self):
        self.data["review_items"][1]["record_id"] = (
            self.data["review_items"][0]["record_id"]
        )

        with self.assertRaisesRegex(ValueError, "Duplicate record_id"):
            validate_prioritization(self.data)

    def test_wrong_batch_is_rejected(self):
        self.data["export_metadata"]["batch_id"] = "wrong-batch"

        with self.assertRaisesRegex(ValueError, "batch ID"):
            validate_prioritization(self.data)

    def test_network_activity_flag_is_rejected(self):
        self.data["export_metadata"]["network_activity_performed"] = True

        with self.assertRaisesRegex(ValueError, "network activity"):
            validate_prioritization(self.data)

    def test_unexpected_item_count_is_rejected(self):
        self.data["review_items"].pop()

        with self.assertRaisesRegex(ValueError, "Expected 248"):
            validate_prioritization(self.data)


if __name__ == "__main__":
    unittest.main()