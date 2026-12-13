"""Unit tests for secscan_gate.policy."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from _bootstrap import ensure_src_on_path

ensure_src_on_path()

from secscan_gate.model import Finding
from secscan_gate.policy import Policy, decide_action, load_policy


def _finding(
    tool: str,
    severity: str,
    *,
    fix_available: bool = False,
    rule_id: str = "rule-1",
) -> Finding:
    return Finding(
        tool=tool,
        rule_id=rule_id,
        severity=severity,
        path="app.py",
        line=10,
        message="sample finding",
        fingerprint="a" * 64,
        fix_available=fix_available,
    )


class TestPolicy(unittest.TestCase):
    def test_load_bundled_default_policy(self) -> None:
        policy = load_policy()
        self.assertEqual(policy.gitleaks_default, "block")
        self.assertEqual(policy.trivy_critical, "block")
        self.assertEqual(policy.trivy_high_with_fix, "block")
        self.assertEqual(policy.trivy_high_without_fix, "warn")
        self.assertEqual(policy.sast_error, "block")
        self.assertEqual(policy.sast_warning, "warn")

    def test_decide_action_default_rules(self) -> None:
        policy = load_policy()

        # Secrets always block.
        self.assertEqual(decide_action(_finding("gitleaks", "SECRET"), policy), "block")

        # Trivy severity and fix availability rules.
        self.assertEqual(decide_action(_finding("trivy", "CRITICAL", fix_available=False), policy), "block")
        self.assertEqual(decide_action(_finding("trivy", "CRITICAL", fix_available=True), policy), "block")
        self.assertEqual(decide_action(_finding("trivy", "HIGH", fix_available=True), policy), "block")
        self.assertEqual(decide_action(_finding("trivy", "HIGH", fix_available=False), policy), "warn")
        self.assertEqual(decide_action(_finding("trivy", "MEDIUM", fix_available=True), policy), "warn")
        self.assertEqual(decide_action(_finding("trivy", "LOW", fix_available=True), policy), "ignore")
        self.assertEqual(decide_action(_finding("trivy", "UNKNOWN"), policy), "warn")

        # SAST severity rules.
        self.assertEqual(decide_action(_finding("sast", "ERROR"), policy), "block")
        self.assertEqual(decide_action(_finding("sast", "WARNING"), policy), "warn")
        self.assertEqual(decide_action(_finding("sast", "INFO"), policy), "ignore")

    def test_custom_policy_and_invalid_action(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            custom_path = Path(tmp) / "custom-policy.toml"
            custom_path.write_text(
                '[trivy]\nhigh_without_fix = "block"\n[sast]\nwarning = "block"\n',
                encoding="utf-8",
            )
            policy = load_policy(custom_path)
            self.assertEqual(
                decide_action(_finding("trivy", "HIGH", fix_available=False), policy), "block"
            )
            self.assertEqual(decide_action(_finding("sast", "WARNING"), policy), "block")

            bad_path = Path(tmp) / "bad-policy.toml"
            bad_path.write_text('[sast]\nerror = "allow"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(bad_path)

    def test_explicit_missing_policy_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                load_policy(Path(tmp) / "does-not-exist.toml")


if __name__ == "__main__":
    unittest.main()
