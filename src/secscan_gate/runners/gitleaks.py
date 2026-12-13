"""Gitleaks runner and JSON report parser."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from ..engines import EngineInfo, find_gitleaks
from ..model import Finding, ScannerResult, compute_fingerprint, normalize_path, redact_secret

# Custom exit code so leaks (99) are cleanly distinguished from fatal errors (1/other).
_GITLEAKS_LEAK_EXIT_CODE = 99


def _scrub_secret(text: str, raw_secret: str, redacted: str) -> str:
    if raw_secret and raw_secret in text:
        return text.replace(raw_secret, redacted)
    return text


def parse_gitleaks_json(data: Any, root: Path | None = None) -> list[Finding]:
    """Parse Gitleaks JSON report into normalised Findings with secrets redacted."""
    if data is None:
        return []
    if not isinstance(data, list):
        raise ValueError(f"Expected Gitleaks JSON list, got {type(data).__name__}")

    findings: list[Finding] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("RuleID") or "gitleaks-secret")
        raw_path = str(item.get("File") or "")
        norm_path = normalize_path(raw_path, root=root)
        line = int(item.get("StartLine") or 0)
        raw_secret = str(item.get("Secret") or "")
        raw_match = str(item.get("Match") or "")
        snippet_source = raw_secret or raw_match or rule_id
        redacted = redact_secret(raw_secret or raw_match)

        description = str(item.get("Description") or f"Secret detected by rule {rule_id}")
        description = _scrub_secret(description, raw_secret, redacted)
        description = _scrub_secret(description, raw_match, redacted)

        commit = str(item.get("Commit") or "").strip()
        commit_suffix = f" [commit {commit[:12]}]" if commit else ""
        redacted_suffix = f" (match: {redacted})" if redacted else ""
        message = f"{description}{redacted_suffix}{commit_suffix}"

        fingerprint = compute_fingerprint("gitleaks", rule_id, norm_path, snippet_source)
        findings.append(
            Finding(
                tool="gitleaks",
                rule_id=rule_id,
                severity="SECRET",
                path=norm_path,
                line=line,
                message=message,
                fingerprint=fingerprint,
                fix_available=False,
                scanner_engine="gitleaks",
            )
        )
    return findings


def run_gitleaks(
    target: Path,
    *,
    engine: EngineInfo | None = None,
    log_opts: str | None = None,
    timeout: int = 300,
) -> ScannerResult:
    """Run Gitleaks against a directory tree or a git commit range.

    - Directory scan (``log_opts is None``): ``gitleaks dir ... <target>``
    - Commit range scan (``log_opts`` set): ``gitleaks git --log-opts=<log_opts> ... <target>``
    """
    resolved_engine = engine or find_gitleaks()
    if not resolved_engine.available or resolved_engine.executable is None:
        return ScannerResult(
            tool="gitleaks",
            engine="gitleaks",
            status="missing",
            error="gitleaks executable not found on PATH",
        )

    # Use a private (0700) temporary directory to prevent world-readable report
    # exposure (mitigates CVE-2026-124039 / CWE-732 in Gitleaks <= 8.30.1).
    try:
        with tempfile.TemporaryDirectory(prefix="secscan-gitleaks-") as tmp_dir:
            tmp_report = Path(tmp_dir) / "report.json"

            subcommand = "git" if log_opts else "dir"
            cmd: list[str] = [
                resolved_engine.executable,
                subcommand,
                "--no-banner",
                "--no-color",
                "--exit-code",
                str(_GITLEAKS_LEAK_EXIT_CODE),
                "--report-format",
                "json",
                "--report-path",
                str(tmp_report),
            ]
            if log_opts:
                cmd.append(f"--log-opts={log_opts}")
            cmd.append(str(target))

            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )

            if proc.returncode not in (0, _GITLEAKS_LEAK_EXIT_CODE):
                stderr = (proc.stderr or proc.stdout or "").strip()
                return ScannerResult(
                    tool="gitleaks",
                    engine="gitleaks",
                    status="error",
                    error=f"gitleaks exited with code {proc.returncode}: {stderr}",
                )

            raw_text = tmp_report.read_text(encoding="utf-8").strip() if tmp_report.is_file() else ""
            if not raw_text:
                findings: list[Finding] = []
            else:
                parsed = json.loads(raw_text)
                findings = parse_gitleaks_json(parsed, root=target)

            return ScannerResult(
                tool="gitleaks",
                engine="gitleaks",
                status="ok",
                findings=findings,
            )
    except (OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError) as exc:
        return ScannerResult(
            tool="gitleaks",
            engine="gitleaks",
            status="error",
            error=f"gitleaks execution failed: {exc}",
        )
