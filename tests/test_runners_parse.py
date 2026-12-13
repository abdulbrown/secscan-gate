"""Unit tests for scanner JSON parsers and engine discovery."""

from __future__ import annotations

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from _bootstrap import ensure_src_on_path

ensure_src_on_path()

from secscan_gate.engines import find_sast
from secscan_gate.model import redact_secret
from secscan_gate.runners.gitleaks import parse_gitleaks_json
from secscan_gate.runners.sast import parse_sast_json
from secscan_gate.runners.trivy import parse_trivy_json

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "scanner-output"


class TestRunnersParse(unittest.TestCase):
    def test_redact_secret_helper(self) -> None:
        self.assertEqual(redact_secret("abcdefghijkl"), "abcd\u2026")
        self.assertEqual(redact_secret("1234"), "****\u2026")
        self.assertEqual(redact_secret(""), "")

    def test_parse_gitleaks_json_redacts_secret(self) -> None:
        raw = json.loads((FIXTURES / "gitleaks.json").read_text(encoding="utf-8"))
        findings = parse_gitleaks_json(raw)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.tool, "gitleaks")
        self.assertEqual(f.rule_id, "github-pat")
        self.assertEqual(f.severity, "SECRET")
        self.assertEqual(f.path, "demo_runtime_token.env")
        self.assertEqual(f.line, 1)
        self.assertIn("TEST\u2026", f.message)
        self.assertNotIn("TEST_SYNTHETIC_NOT_A_REAL_SECRET_987654", f.message)
        self.assertEqual(len(f.fingerprint), 64)

    def test_parse_trivy_json_vulns_and_misconfigs(self) -> None:
        raw = json.loads((FIXTURES / "trivy.json").read_text(encoding="utf-8"))
        findings = parse_trivy_json(raw)
        # 5 vulns + 1 FAIL misconfig (the PASS misconfig must be ignored)
        self.assertEqual(len(findings), 6)

        by_rule = {f.rule_id: f for f in findings}
        self.assertIn("CVE-2020-14343", by_rule)
        self.assertEqual(by_rule["CVE-2020-14343"].severity, "CRITICAL")
        self.assertTrue(by_rule["CVE-2020-14343"].fix_available)

        self.assertIn("CVE-2099-00001", by_rule)
        self.assertEqual(by_rule["CVE-2099-00001"].severity, "HIGH")
        self.assertFalse(by_rule["CVE-2099-00001"].fix_available)

        self.assertIn("DS002", by_rule)
        self.assertEqual(by_rule["DS002"].path, "Dockerfile")
        self.assertEqual(by_rule["DS002"].line, 1)
        self.assertTrue(by_rule["DS002"].fix_available)
        self.assertNotIn("DS026", by_rule)

    def test_parse_opengrep_json(self) -> None:
        raw = json.loads((FIXTURES / "opengrep.json").read_text(encoding="utf-8"))
        findings = parse_sast_json(raw, engine="opengrep")
        self.assertEqual(len(findings), 3)
        self.assertEqual(findings[0].tool, "sast")
        self.assertEqual(findings[0].scanner_engine, "opengrep")
        self.assertEqual(findings[0].severity, "ERROR")
        self.assertEqual(findings[0].line, 16)
        self.assertEqual(findings[1].severity, "WARNING")
        self.assertEqual(findings[2].severity, "INFO")

    def test_sast_engine_prefers_opengrep_then_semgrep_with_metrics_off(self) -> None:
        def which_both(name: str, path: str | None = None) -> str | None:
            return f"/usr/local/bin/{name}"

        def which_semgrep_only(name: str, path: str | None = None) -> str | None:
            return "/usr/local/bin/semgrep" if name == "semgrep" else None

        def which_none(name: str, path: str | None = None) -> str | None:
            return None

        with patch("secscan_gate.engines.shutil.which", side_effect=which_both):
            info = find_sast()
            self.assertTrue(info.available)
            self.assertEqual(info.name, "opengrep")
            self.assertEqual(info.extra_args, ())

        with patch("secscan_gate.engines.shutil.which", side_effect=which_semgrep_only):
            info = find_sast()
            self.assertTrue(info.available)
            self.assertEqual(info.name, "semgrep")
            self.assertIn("--metrics=off", info.extra_args)

        with patch("secscan_gate.engines.shutil.which", side_effect=which_none):
            info = find_sast()
            self.assertFalse(info.available)


if __name__ == "__main__":
    unittest.main()
