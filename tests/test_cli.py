import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from rotations.cli import EXIT_CLEAN, EXIT_FINDINGS, EXIT_INPUT_ERROR, main

HERE = Path(__file__).resolve().parent.parent
SAMPLE = str(HERE / "samples" / "vault.json")


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


def clean_estate():
    handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    json.dump(
        {
            "as_of": "2026-12-30",
            "keys": [
                {
                    "name": "orders-master",
                    "created": "2025-01-01",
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
        },
        handle,
    )
    handle.close()
    return handle.name


class SampleRunTests(unittest.TestCase):
    def test_the_sample_exits_two_on_high(self):
        code, out, _ = run(SAMPLE, "--fail-on", "high")
        self.assertEqual(code, EXIT_FINDINGS)
        self.assertIn("ROT001", out)

    def test_the_sample_exits_zero_without_a_gate(self):
        code, out, _ = run(SAMPLE)
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("9 finding(s)", out)

    def test_the_table_lists_every_key(self):
        _, out, _ = run(SAMPLE)
        for name in ("orders-master", "archive-key", "legacy-signing", "reports-master"):
            self.assertIn(name, out)

    def test_the_header_counts_what_is_overdue(self):
        _, out, _ = run(SAMPLE)
        self.assertIn("2 key(s) and 1 secret(s) overdue", out)

    def test_json_output_parses(self):
        _, out, _ = run(SAMPLE, "--json")
        payload = json.loads(out)
        self.assertEqual(payload["counts"]["high"], 4)
        self.assertEqual(payload["overdue_keys"], ["orders-master", "legacy-signing"])

    def test_a_clean_estate_exits_zero_with_a_gate(self):
        code, out, _ = run(clean_estate(), "--fail-on", "low")
        self.assertEqual(code, EXIT_CLEAN)
        self.assertIn("no findings", out)


class ErrorTests(unittest.TestCase):
    def test_a_missing_file_exits_one(self):
        code, _, err = run("/tmp/definitely-not-here-vault.json")
        self.assertEqual(code, EXIT_INPUT_ERROR)
        self.assertIn("error:", err)

    def test_invalid_json_exits_one(self):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write("{not json")
        handle.close()
        code, _, err = run(handle.name)
        self.assertEqual(code, EXIT_INPUT_ERROR)
        self.assertIn("not valid JSON", err)


if __name__ == "__main__":
    unittest.main()
