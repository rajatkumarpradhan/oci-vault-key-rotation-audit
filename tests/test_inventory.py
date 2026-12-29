import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from rotations.inventory import Estate, InventoryError, Key, load_estate

HERE = Path(__file__).resolve().parent.parent


def write(payload):
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(payload, handle)
    handle.close()
    return handle.name


def base():
    return {
        "as_of": "2026-12-30",
        "keys": [
            {
                "name": "orders-master",
                "protection_mode": "HSM",
                "algorithm": "AES",
                "length": 256,
                "created": "2025-03-01",
                "rotation_interval_days": 90,
                "last_rotated": "2026-12-01",
                "versions": 3,
                "auto_rotation": True,
            }
        ],
        "secrets": [
            {
                "name": "db-password",
                "rotation_interval_days": 30,
                "last_rotated": "2026-12-20",
                "auto_rotation": True,
                "consumers": ["checkout-api"],
            }
        ],
    }


class SampleTests(unittest.TestCase):
    def test_reads_the_sample(self):
        estate = load_estate(HERE / "samples" / "vault.json")
        self.assertEqual(len(estate.keys), 4)
        self.assertEqual(len(estate.secrets), 3)
        self.assertEqual(estate.as_of, date(2026, 12, 30))

    def test_lookups_find_and_miss(self):
        estate = load_estate(HERE / "samples" / "vault.json")
        self.assertEqual(estate.key("orders-master").algorithm, "AES")
        self.assertIsNone(estate.key("nothing"))
        self.assertEqual(estate.secret("db-password").consumers[0], "checkout-api")
        self.assertIsNone(estate.secret("nothing"))

    def test_a_never_rotated_key_uses_its_creation(self):
        estate = load_estate(HERE / "samples" / "vault.json")
        self.assertEqual(estate.key("archive-key").rotated_at, date(2025, 6, 10))

    def test_the_estate_is_a_record(self):
        self.assertIsInstance(load_estate(write(base())), Estate)
        self.assertIsInstance(load_estate(write(base())).keys[0], Key)

    def test_today_is_used_when_the_inventory_has_no_date(self):
        payload = base()
        del payload["as_of"]
        self.assertEqual(load_estate(write(payload), today=date(2027, 1, 5)).as_of, date(2027, 1, 5))


class RefusalTests(unittest.TestCase):
    def assert_refused(self, payload, fragment):
        with self.assertRaises(InventoryError) as caught:
            load_estate(write(payload))
        self.assertIn(fragment, str(caught.exception))

    def test_an_empty_estate_is_refused(self):
        payload = {"as_of": "2026-12-30", "keys": [], "secrets": []}
        self.assert_refused(payload, "at least one key or secret")

    def test_a_duplicate_key_is_refused(self):
        payload = base()
        payload["keys"].append(dict(payload["keys"][0]))
        self.assert_refused(payload, "appears twice")

    def test_a_duplicate_secret_is_refused(self):
        payload = base()
        payload["secrets"].append(dict(payload["secrets"][0]))
        self.assert_refused(payload, "appears twice")

    def test_an_unknown_protection_mode_is_refused(self):
        payload = base()
        payload["keys"][0]["protection_mode"] = "MAGIC"
        self.assert_refused(payload, "protection_mode must be one of")

    def test_a_key_without_a_created_date_is_refused(self):
        payload = base()
        del payload["keys"][0]["created"]
        self.assert_refused(payload, "created")

    def test_a_bad_date_is_refused(self):
        payload = base()
        payload["keys"][0]["last_rotated"] = "1 December 2026"
        self.assert_refused(payload, "is not a date")

    def test_an_interval_above_ten_years_is_refused(self):
        payload = base()
        payload["keys"][0]["rotation_interval_days"] = 3651
        self.assert_refused(payload, "above ten years")

    def test_a_text_interval_is_refused(self):
        payload = base()
        payload["keys"][0]["rotation_interval_days"] = "ninety"
        self.assert_refused(payload, "not a number")

    def test_a_fractional_interval_is_refused(self):
        payload = base()
        payload["secrets"][0]["rotation_interval_days"] = 30.5
        self.assert_refused(payload, "whole number")

    def test_a_text_flag_is_refused(self):
        payload = base()
        payload["keys"][0]["auto_rotation"] = "yes"
        self.assert_refused(payload, "true or false")

    def test_consumers_that_are_not_a_list_are_refused(self):
        payload = base()
        payload["secrets"][0]["consumers"] = "checkout-api"
        self.assert_refused(payload, "consumers must be a list")

    def test_a_blank_name_is_refused(self):
        payload = base()
        payload["keys"][0]["name"] = "  "
        self.assert_refused(payload, "non-empty string")

    def test_a_key_that_is_not_an_object_is_refused(self):
        payload = base()
        payload["keys"] = ["orders-master"]
        self.assert_refused(payload, "must be a JSON object")

    def test_a_top_level_list_is_refused(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write("[]")
        handle.close()
        with self.assertRaises(InventoryError):
            load_estate(handle.name)

    def test_invalid_json_is_refused(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write("{not json")
        handle.close()
        with self.assertRaises(InventoryError):
            load_estate(handle.name)

    def test_a_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            load_estate("/tmp/definitely-not-here-vault.json")


class AgeTests(unittest.TestCase):
    def test_age_counts_days_since_the_last_rotation(self):
        key = Key("k", "HSM", "AES", 256, date(2025, 1, 1), 90, date(2026, 12, 1), 2, True)
        self.assertEqual(key.age_days(date(2026, 12, 30)), 29)

    def test_overdue_is_zero_inside_the_interval(self):
        key = Key("k", "HSM", "AES", 256, date(2025, 1, 1), 90, date(2026, 12, 1), 2, True)
        self.assertEqual(key.overdue_days(date(2026, 12, 30)), 0)

    def test_overdue_counts_days_past_the_interval(self):
        key = Key("k", "HSM", "AES", 256, date(2025, 1, 1), 90, date(2026, 9, 1), 2, True)
        self.assertEqual(key.overdue_days(date(2026, 12, 30)), 30)

    def test_a_key_without_an_interval_is_never_overdue(self):
        key = Key("k", "HSM", "AES", 256, date(2025, 1, 1), 0, None, 2, False)
        self.assertEqual(key.overdue_days(date(2026, 12, 30)), 0)


if __name__ == "__main__":
    unittest.main()
