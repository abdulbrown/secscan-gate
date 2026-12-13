"""Unit tests for secscan_gate.exceptions and fingerprint stability."""

from __future__ import annotations

from datetime import date
from pathlib import Path
import tempfile
import unittest

from _bootstrap import ensure_src_on_path

ensure_src_on_path()

from secscan_gate.exceptions import apply_exceptions, load_exceptions
from secscan_gate.model import Finding, compute_fingerprint
from secscan_gate.policy import Policy


class TestExceptions(unittest.TestCase):
    def _sample_finding(self, line: int = 12) -> Finding:
        fp = compute_fingerprint("sast", "python-eval-exec", "src/demo.py", "  eval( user_input ) ")
        return Finding(
            tool="sast",
            rule_id="python-eval-exec",
            severity="ERROR",
            path="src/demo.py",
            line=line,
            message="Avoid eval()",
            fingerprint=fp,
        )

    def test_fingerprint_ignores_line_number_and_whitespace(self) -> None:
        fp1 = compute_fingerprint("sast", "python-eval-exec", "src\\demo.py", "  eval(x)  ")
        fp2 = compute_fingerprint("sast", "python-eval-exec", "./src/demo.py", "eval(x)")
        self.assertEqual(fp1, fp2)
        self.assertEqual(len(fp1), 64)

    def test_active_exception_suppresses_blocking_finding(self) -> None:
        finding = self._sample_finding()
        with tempfile.TemporaryDirectory() as tmp:
            exc_file = Path(tmp) / ".secscan-exceptions.toml"
            exc_file.write_text(
                f"""
[[exceptions]]
fingerprint = "{finding.fingerprint}"
reason = "Legacy calculator module slated for removal"
owner = "security-lead@example.com"
expires = "2026-12-31"
""",
                encoding="utf-8",
            )
            exc_set = load_exceptions(exc_file, today=date(2026, 12, 13))
            self.assertIn(finding.fingerprint, exc_set.active)
            self.assertEqual(len(exc_set.expired), 0)
            self.assertEqual(len(exc_set.invalid), 0)

            evaluated = apply_exceptions([finding], Policy(), exc_set)
            self.assertEqual(evaluated[0].policy_action, "block")
            self.assertEqual(evaluated[0].effective_action, "excepted")
            self.assertEqual(evaluated[0].exception_status, "applied")

    def test_expired_exception_does_not_suppress_and_is_reported(self) -> None:
        finding = self._sample_finding()
        with tempfile.TemporaryDirectory() as tmp:
            exc_file = Path(tmp) / ".secscan-exceptions.toml"
            exc_file.write_text(
                f"""
[[exceptions]]
fingerprint = "{finding.fingerprint}"
reason = "Temporary risk acceptance"
owner = "app-owner@example.com"
expires = "2026-01-15"
""",
                encoding="utf-8",
            )
            exc_set = load_exceptions(exc_file, today=date(2026, 12, 13))
            self.assertNotIn(finding.fingerprint, exc_set.active)
            self.assertIn(finding.fingerprint, exc_set.expired)

            evaluated = apply_exceptions([finding], Policy(), exc_set)
            self.assertEqual(evaluated[0].effective_action, "block")
            self.assertEqual(evaluated[0].exception_status, "expired")
            self.assertIn("exception expired", evaluated[0].exception_note or "")

    def test_incomplete_and_malformed_exceptions_do_not_count(self) -> None:
        finding = self._sample_finding()
        with tempfile.TemporaryDirectory() as tmp:
            exc_file = Path(tmp) / ".secscan-exceptions.toml"
            exc_file.write_text(
                f"""
[[exceptions]]
fingerprint = "{finding.fingerprint}"
reason = "Missing owner and expires"

[[exceptions]]
fingerprint = "1111111111111111111111111111111111111111111111111111111111111111"
reason = "Bad date format"
owner = "owner@example.com"
expires = "12/31/2026"
""",
                encoding="utf-8",
            )
            exc_set = load_exceptions(exc_file, today=date(2026, 12, 13))
            self.assertEqual(len(exc_set.active), 0)
            self.assertEqual(len(exc_set.invalid), 2)

            evaluated = apply_exceptions([finding], Policy(), exc_set)
            self.assertEqual(evaluated[0].effective_action, "block")
            self.assertEqual(evaluated[0].exception_status, "invalid")


if __name__ == "__main__":
    unittest.main()
