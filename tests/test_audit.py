import unittest
from datetime import date
from pathlib import Path

from rotations.audit import MAX_INTERVAL_DAYS, MAX_VERSIONS, audit
from rotations.inventory import Estate, Key, Secret, load_estate

HERE = Path(__file__).resolve().parent.parent
AS_OF = date(2026, 12, 30)


def key(name="orders-master", interval=90, last=date(2026, 12, 1), versions=3, auto=True,
        created=date(2025, 1, 1), mode="HSM"):
    return Key(name, mode, "AES", 256, created, interval, last, versions, auto)


def secret(name="db-password", interval=30, last=date(2026, 12, 20), auto=True, consumers=("checkout-api",)):
    return Secret(name, interval, last, auto, tuple(consumers))


def estate(keys=None, secrets=None):
    return Estate(AS_OF, tuple(keys if keys is not None else [key()]), tuple(secrets if secrets is not None else [secret()]))


def codes(result):
    return sorted({finding.code for finding in result.findings})


class CleanTests(unittest.TestCase):
    def test_a_clean_estate_has_no_findings(self):
        result = audit(estate())
        self.assertEqual(result.findings, ())
        self.assertEqual(result.counts, {"low": 0, "medium": 0, "high": 0})

    def test_a_clean_estate_has_nothing_overdue(self):
        result = audit(estate())
        self.assertEqual(result.overdue_keys, ())
        self.assertEqual(result.overdue_secrets, ())
        self.assertEqual(result.worst_overdue, 0)


class KeyTests(unittest.TestCase):
    def test_auto_rotation_off_is_a_high_finding(self):
        result = audit(estate([key(auto=False)]))
        self.assertIn("ROT001", codes(result))
        self.assertEqual([f.severity for f in result.findings if f.code == "ROT001"], ["high"])

    def test_an_overdue_key_is_a_high_finding(self):
        result = audit(estate([key(interval=90, last=date(2026, 9, 1))]))
        self.assertIn("ROT002", codes(result))

    def test_a_key_inside_its_interval_is_fine(self):
        result = audit(estate([key(interval=90, last=date(2026, 12, 1))]))
        self.assertNotIn("ROT002", codes(result))

    def test_a_missing_interval_is_a_medium_finding(self):
        result = audit(estate([key(interval=0, auto=False)]))
        self.assertIn("ROT003", codes(result))

    def test_an_interval_over_a_year_is_a_medium_finding(self):
        result = audit(estate([key(interval=MAX_INTERVAL_DAYS + 1, last=date(2026, 12, 1))]))
        self.assertIn("ROT003", codes(result))

    def test_an_interval_of_exactly_a_year_is_fine(self):
        result = audit(estate([key(interval=MAX_INTERVAL_DAYS, last=date(2026, 12, 1))]))
        self.assertNotIn("ROT003", codes(result))

    def test_version_sprawl_is_a_low_finding(self):
        result = audit(estate([key(versions=MAX_VERSIONS + 1)]))
        self.assertIn("ROT006", codes(result))
        self.assertEqual([f.severity for f in result.findings if f.code == "ROT006"], ["low"])

    def test_versions_at_the_limit_are_fine(self):
        result = audit(estate([key(versions=MAX_VERSIONS)]))
        self.assertNotIn("ROT006", codes(result))

    def test_the_overdue_key_is_listed(self):
        result = audit(estate([key(interval=90, last=date(2026, 9, 1))]))
        self.assertEqual(result.overdue_keys, ("orders-master",))

    def test_the_worst_overdue_counts_the_days(self):
        result = audit(estate([key(interval=90, last=date(2026, 9, 1))]))
        self.assertEqual(result.worst_overdue, 30)


class SecretTests(unittest.TestCase):
    def test_auto_rotation_off_is_a_medium_finding(self):
        result = audit(estate(secrets=[secret(auto=False)]))
        self.assertIn("ROT004", codes(result))
        self.assertEqual([f.severity for f in result.findings if f.code == "ROT004"], ["medium"])

    def test_an_overdue_secret_is_a_high_finding(self):
        result = audit(estate(secrets=[secret(interval=30, last=date(2026, 6, 1))]))
        self.assertIn("ROT005", codes(result))
        self.assertEqual([f.severity for f in result.findings if f.code == "ROT005"], ["high"])

    def test_a_secret_inside_its_interval_is_fine(self):
        result = audit(estate(secrets=[secret(interval=30, last=date(2026, 12, 20))]))
        self.assertNotIn("ROT005", codes(result))

    def test_a_secret_with_no_consumer_is_a_low_finding(self):
        result = audit(estate(secrets=[secret(consumers=())]))
        self.assertIn("ROT007", codes(result))

    def test_a_never_rotated_secret_is_not_called_overdue(self):
        result = audit(estate(secrets=[secret(last=None, interval=30)]))
        self.assertNotIn("ROT005", codes(result))

    def test_the_overdue_secret_is_listed(self):
        result = audit(estate(secrets=[secret(interval=30, last=date(2026, 6, 1))]))
        self.assertEqual(result.overdue_secrets, ("db-password",))


class OrderingTests(unittest.TestCase):
    def test_findings_are_sorted_by_severity_then_code(self):
        result = audit(estate(
            keys=[key(auto=False), key(name="b", versions=99, last=date(2026, 9, 1))],
            secrets=[secret(auto=False)],
        ))
        order = [f.severity for f in result.findings]
        self.assertEqual(order, sorted(order, key=lambda s: {"high": 0, "medium": 1, "low": 2}[s]))

    def test_at_or_above_keeps_the_floor(self):
        result = audit(estate([key(auto=False)]))
        self.assertTrue(all(f.severity == "high" for f in result.at_or_above("high")))

    def test_counts_group_the_findings(self):
        result = audit(estate([key(auto=False)]))
        self.assertEqual(result.counts["high"], 1)

    def test_the_dictionary_carries_the_keys(self):
        payload = audit(estate()).as_dict()
        self.assertEqual(payload["as_of"], "2026-12-30")
        self.assertEqual(payload["keys"][0]["name"], "orders-master")
        self.assertEqual(payload["findings"], [])

    def test_the_sample_reports_the_expected_findings(self):
        result = audit(load_estate(HERE / "samples" / "vault.json"))
        self.assertEqual(codes(result), ["ROT001", "ROT002", "ROT003", "ROT004", "ROT005", "ROT006", "ROT007"])
        self.assertEqual(result.counts, {"low": 2, "medium": 3, "high": 4})


if __name__ == "__main__":
    unittest.main()
