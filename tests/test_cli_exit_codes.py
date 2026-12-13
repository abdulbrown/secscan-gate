"""Unit tests for CLI exit codes (0 pass, 1 block, 2 gate error) and fail-closed modes."""

from __future__ import annotations

from datetime import date
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from _bootstrap import ensure_src_on_path

ensure_src_on_path()

from secscan_gate.cli import EXIT_BLOCK, EXIT_ERROR, EXIT_PASS, build_parser, run_scan
from secscan_gate.model import ScannerResult
from secscan_gate.runners.gitleaks import parse_gitleaks_json
from secscan_gate.runners.sast import parse_sast_json
from secscan_gate.runners.trivy import parse_trivy_json

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "scanner-output"


def _ok_empty(tool: str, engine: str | None = None):
    def _runner(*args, **kwargs) -> ScannerResult:
        return ScannerResult(tool=tool, engine=engine or tool, status="ok", findings=[])

    return _runner


def _missing(tool: str, engine: str | None = None):
    def _runner(*args, **kwargs) -> ScannerResult:
        return ScannerResult(
            tool=tool,
            engine=engine or tool,
            status="missing",
            error=f"{engine or tool} not found on PATH",
        )

    return _runner


def _crashed(tool: str, engine: str | None = None):
    def _runner(*args, **kwargs) -> ScannerResult:
        return ScannerResult(
            tool=tool,
            engine=engine or tool,
            status="error",
            error=f"{engine or tool} crashed unexpectedly",
        )

    return _runner


class TestCliExitCodes(unittest.TestCase):
    def _run(self, argv: list[str], runners: dict, today: date | None = None) -> tuple[int, str, str]:
        parser = build_parser()
        args = parser.parse_args(argv)
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with patch("sys.stdout", stdout_buf), patch("sys.stderr", stderr_buf):
            code = run_scan(args, runners=runners, today=today)
        return code, stdout_buf.getvalue(), stderr_buf.getvalue()

    def test_clean_app_exits_0_and_writes_pass_verdict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "folder with spaces"
            target.mkdir()
            out_dir = Path(tmp) / "out dir"
            runners = {
                "gitleaks": _ok_empty("gitleaks"),
                "trivy": _ok_empty("trivy"),
                "sast": _ok_empty("sast", "opengrep"),
            }
            code, _, _ = self._run(
                ["scan", str(target), "--mode", "local", "--out", str(out_dir)],
                runners=runners,
            )
            self.assertEqual(code, EXIT_PASS)
            verdict = json.loads((out_dir / "verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["verdict"], "pass")
            self.assertEqual(verdict["exit_code"], 0)

    def test_blocking_findings_exit_1_with_all_three_tools(self) -> None:
        gl_findings = parse_gitleaks_json(json.loads((FIXTURES / "gitleaks.json").read_text(encoding="utf-8")))
        tr_findings = parse_trivy_json(json.loads((FIXTURES / "trivy.json").read_text(encoding="utf-8")))
        og_findings = parse_sast_json(json.loads((FIXTURES / "opengrep.json").read_text(encoding="utf-8")))

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "vuln-copy"
            target.mkdir()
            out_dir = Path(tmp) / ".secscan"
            runners = {
                "gitleaks": lambda *a, **kw: ScannerResult("gitleaks", "gitleaks", "ok", gl_findings),
                "trivy": lambda *a, **kw: ScannerResult("trivy", "trivy", "ok", tr_findings),
                "sast": lambda *a, **kw: ScannerResult("sast", "opengrep", "ok", og_findings),
            }
            code, _, _ = self._run(
                ["scan", str(target), "--mode", "local", "--out", str(out_dir)],
                runners=runners,
            )
            self.assertEqual(code, EXIT_BLOCK)
            verdict = json.loads((out_dir / "verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["verdict"], "block")
            tools = {f["tool"] for f in verdict["findings"]}
            self.assertEqual(tools, {"gitleaks", "trivy", "sast"})

    def test_missing_scanner_fails_closed_in_ci_and_server_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "app"
            target.mkdir()
            runners = {
                "gitleaks": _ok_empty("gitleaks"),
                "trivy": _ok_empty("trivy"),
                "sast": _missing("sast", "opengrep"),
            }
            for mode in ("ci", "server"):
                out_dir = Path(tmp) / f"out-{mode}"
                code, _, stderr = self._run(
                    ["scan", str(target), "--mode", mode, "--out", str(out_dir)],
                    runners=runners,
                )
                self.assertEqual(code, EXIT_ERROR, f"Expected exit 2 in {mode} mode")
                self.assertIn("ERROR", stderr)
                verdict = json.loads((out_dir / "verdict.json").read_text(encoding="utf-8"))
                self.assertEqual(verdict["verdict"], "error")

    def test_missing_scanner_warns_in_local_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "app"
            target.mkdir()
            out_dir = Path(tmp) / "out-local"
            runners = {
                "gitleaks": _ok_empty("gitleaks"),
                "trivy": _ok_empty("trivy"),
                "sast": _missing("sast", "opengrep"),
            }
            code, _, stderr = self._run(
                ["scan", str(target), "--mode", "local", "--out", str(out_dir)],
                runners=runners,
            )
            self.assertEqual(code, EXIT_PASS)
            self.assertIn("WARNING", stderr)
            verdict = json.loads((out_dir / "verdict.json").read_text(encoding="utf-8"))
            self.assertEqual(verdict["verdict"], "pass")
            self.assertEqual(len(verdict["warnings"]), 1)

    def test_crashing_scanner_exits_2_in_ci_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "app"
            target.mkdir()
            out_dir = Path(tmp) / "out"
            runners = {
                "gitleaks": _ok_empty("gitleaks"),
                "trivy": _crashed("trivy"),
                "sast": _ok_empty("sast", "opengrep"),
            }
            code, _, _ = self._run(
                ["scan", str(target), "--mode", "ci", "--out", str(out_dir)],
                runners=runners,
            )
            self.assertEqual(code, EXIT_ERROR)

    def test_expired_exception_still_blocks_and_reports_expired(self) -> None:
        og_findings = parse_sast_json(json.loads((FIXTURES / "opengrep.json").read_text(encoding="utf-8")))
        blocking_fp = og_findings[0].fingerprint

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "app"
            target.mkdir()
            (target / ".secscan-exceptions.toml").write_text(
                f"""
[[exceptions]]
fingerprint = "{blocking_fp}"
reason = "Old waiver"
owner = "owner@example.com"
expires = "2025-12-31"
""",
                encoding="utf-8",
            )
            out_dir = Path(tmp) / "out"
            runners = {
                "gitleaks": _ok_empty("gitleaks"),
                "trivy": _ok_empty("trivy"),
                "sast": lambda *a, **kw: ScannerResult("sast", "opengrep", "ok", og_findings),
            }
            code, _, _ = self._run(
                ["scan", str(target), "--mode", "ci", "--out", str(out_dir)],
                runners=runners,
                today=date(2026, 12, 13),
            )
            self.assertEqual(code, EXIT_BLOCK)
            summary = (out_dir / "summary.md").read_text(encoding="utf-8")
            self.assertIn("exception expired", summary)

    def test_active_exception_allows_pass_when_all_blockers_excepted(self) -> None:
        og_findings = parse_sast_json(json.loads((FIXTURES / "opengrep.json").read_text(encoding="utf-8")))
        blocking_fp = og_findings[0].fingerprint

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "app"
            target.mkdir()
            (target / ".secscan-exceptions.toml").write_text(
                f"""
[[exceptions]]
fingerprint = "{blocking_fp}"
reason = "Reviewed and accepted until Q1 refactor"
owner = "owner@example.com"
expires = "2027-03-31"
""",
                encoding="utf-8",
            )
            out_dir = Path(tmp) / "out"
            runners = {
                "gitleaks": _ok_empty("gitleaks"),
                "trivy": _ok_empty("trivy"),
                "sast": lambda *a, **kw: ScannerResult("sast", "opengrep", "ok", og_findings),
            }
            code, _, _ = self._run(
                ["scan", str(target), "--mode", "ci", "--out", str(out_dir)],
                runners=runners,
                today=date(2026, 12, 13),
            )
            self.assertEqual(code, EXIT_PASS)

    def test_missing_target_path_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            code, _, _ = self._run(
                ["scan", str(Path(tmp) / "no-such-dir"), "--mode", "local", "--out", str(out_dir)],
                runners={},
            )
            self.assertEqual(code, EXIT_ERROR)


if __name__ == "__main__":
    unittest.main()
