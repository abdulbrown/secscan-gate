"""Unit tests for secscan_gate.report (verdict.json, results.sarif, summary.md)."""

from __future__ import annotations

from datetime import date
import json
from pathlib import Path
import tempfile
import unittest

from _bootstrap import ensure_src_on_path

ensure_src_on_path()

from secscan_gate.cli import evaluate_gate
from secscan_gate.exceptions import load_exceptions
from secscan_gate.model import ScannerResult
from secscan_gate.policy import load_policy
from secscan_gate.report import write_reports
from secscan_gate.runners.gitleaks import parse_gitleaks_json
from secscan_gate.runners.sast import parse_sast_json
from secscan_gate.runners.trivy import parse_trivy_json

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "scanner-output"


class TestReport(unittest.TestCase):
    def _load_all_scanner_results(self) -> list[ScannerResult]:
        gl_raw = json.loads((FIXTURES / "gitleaks.json").read_text(encoding="utf-8"))
        tr_raw = json.loads((FIXTURES / "trivy.json").read_text(encoding="utf-8"))
        og_raw = json.loads((FIXTURES / "opengrep.json").read_text(encoding="utf-8"))
        return [
            ScannerResult(tool="gitleaks", engine="gitleaks", status="ok", findings=parse_gitleaks_json(gl_raw)),
            ScannerResult(tool="trivy", engine="trivy", status="ok", findings=parse_trivy_json(tr_raw)),
            ScannerResult(tool="sast", engine="opengrep", status="ok", findings=parse_sast_json(og_raw, engine="opengrep")),
        ]

    def test_writes_verdict_sarif_and_summary_without_raw_secrets(self) -> None:
        scanner_results = self._load_all_scanner_results()
        sast_finding = scanner_results[2].findings[0]
        trivy_finding = scanner_results[1].findings[0]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            exc_file = tmp_path / ".secscan-exceptions.toml"
            exc_file.write_text(
                f"""
[[exceptions]]
fingerprint = "{sast_finding.fingerprint}"
reason = "Approved temporary waiver"
owner = "eng-lead@example.com"
expires = "2026-12-31"

[[exceptions]]
fingerprint = "{trivy_finding.fingerprint}"
reason = "Expired waiver for PyYAML"
owner = "platform@example.com"
expires = "2026-01-01"
""",
                encoding="utf-8",
            )
            exceptions = load_exceptions(exc_file, today=date(2026, 12, 13))
            report = evaluate_gate(
                mode="ci",
                target=str(tmp_path),
                scanner_results=scanner_results,
                policy=load_policy(),
                exceptions=exceptions,
            )

            out_dir = tmp_path / ".secscan"
            paths = write_reports(report, out_dir)

            # 1. verdict.json checks
            verdict_data = json.loads(paths["verdict"].read_text(encoding="utf-8"))
            self.assertEqual(verdict_data["verdict"], "block")
            self.assertEqual(verdict_data["exit_code"], 1)
            self.assertEqual(verdict_data["summary"]["excepted"], 1)
            self.assertEqual(verdict_data["summary"]["expired_exceptions"], 1)
            self.assertGreaterEqual(verdict_data["summary"]["blocked"], 3)

            # 2. results.sarif checks: SARIF 2.1.0 with one run per tool
            sarif_data = json.loads(paths["sarif"].read_text(encoding="utf-8"))
            self.assertEqual(sarif_data["version"], "2.1.0")
            self.assertEqual(len(sarif_data["runs"]), 3)
            run_drivers = [run["tool"]["driver"]["name"] for run in sarif_data["runs"]]
            self.assertEqual(run_drivers, ["gitleaks", "trivy", "opengrep"])
            # Excepted SAST finding should include SARIF suppression metadata.
            sast_run_results = sarif_data["runs"][2]["results"]
            excepted_sarif = [r for r in sast_run_results if r.get("suppressions")]
            self.assertEqual(len(excepted_sarif), 1)

            # 3. summary.md checks
            summary_md = paths["summary"].read_text(encoding="utf-8")
            self.assertIn("BLOCKED", summary_md)
            self.assertIn("exception expired", summary_md)
            self.assertIn("gitleaks", summary_md)
            self.assertIn("trivy", summary_md)
            self.assertIn("opengrep", summary_md)

            # 4. Raw synthetic secret value must NEVER appear in any written report.
            raw_secret = "TEST_SYNTHETIC_NOT_A_REAL_SECRET_987654"
            for report_path in paths.values():
                content = report_path.read_text(encoding="utf-8")
                self.assertNotIn(raw_secret, content)
                self.assertIn("TEST\u2026", content)


if __name__ == "__main__":
    unittest.main()
