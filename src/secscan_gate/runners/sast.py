"""SAST runner supporting Opengrep (preferred) and Semgrep CE (fallback, always --metrics=off)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
from typing import Any

from ..engines import EngineInfo, find_sast
from ..model import Finding, ScannerResult, compute_fingerprint, normalize_path

_SEVERITY_MAP = {
    "ERROR": "ERROR",
    "CRITICAL": "ERROR",
    "HIGH": "ERROR",
    "WARNING": "WARNING",
    "WARN": "WARNING",
    "MEDIUM": "WARNING",
    "INFO": "INFO",
    "LOW": "INFO",
}


def default_rules_dir() -> Path:
    """Return the repository default ``rules/`` directory."""
    return Path(__file__).resolve().parents[3] / "rules"


def _read_source_line(root: Path | None, rel_path: str, line_no: int) -> str:
    if root is None or not rel_path or line_no <= 0:
        return ""
    candidate = root / rel_path
    if not candidate.is_file():
        return ""
    try:
        lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1]
    except OSError:
        return ""
    return ""


def parse_sast_json(
    data: Any,
    *,
    engine: str = "opengrep",
    root: Path | None = None,
) -> list[Finding]:
    """Parse Opengrep/Semgrep JSON output into normalised Findings."""
    if data is None:
        return []
    if not isinstance(data, dict):
        raise ValueError(f"Expected SAST JSON object, got {type(data).__name__}")

    results = data.get("results") or []
    if not isinstance(results, list):
        raise ValueError("Expected SAST 'results' field to be a list")

    findings: list[Finding] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("check_id") or "sast-rule")
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        raw_sev = str(extra.get("severity") or "WARNING").strip().upper()
        severity = _SEVERITY_MAP.get(raw_sev, "WARNING")

        raw_path = str(item.get("path") or "")
        norm_path = normalize_path(raw_path, root=root)

        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        line = int(start.get("line") or 0)

        message = str(extra.get("message") or f"SAST rule '{rule_id}' matched").strip()
        raw_lines = str(extra.get("lines") or "").strip()
        if not raw_lines or raw_lines.lower() == "requires login":
            raw_lines = _read_source_line(root, norm_path, line)
        snippet = raw_lines or message

        fingerprint = compute_fingerprint("sast", rule_id, norm_path, snippet)
        findings.append(
            Finding(
                tool="sast",
                rule_id=rule_id,
                severity=severity,
                path=norm_path,
                line=line,
                message=message,
                fingerprint=fingerprint,
                fix_available=False,
                scanner_engine=engine,
            )
        )
    return findings


def run_sast(
    target: Path,
    *,
    rules_dir: Path | None = None,
    engine: EngineInfo | None = None,
    timeout: int = 300,
) -> ScannerResult:
    """Run Opengrep (or Semgrep fallback with ``--metrics=off``) against ``target``."""
    resolved_engine = engine or find_sast()
    if not resolved_engine.available or resolved_engine.executable is None:
        return ScannerResult(
            tool="sast",
            engine=resolved_engine.name,
            status="missing",
            error="neither opengrep nor semgrep executable found on PATH",
        )

    effective_rules = rules_dir or default_rules_dir()
    if not effective_rules.exists():
        return ScannerResult(
            tool="sast",
            engine=resolved_engine.name,
            status="error",
            error=f"SAST rules path does not exist: {effective_rules}",
        )

    cmd: list[str] = [
        resolved_engine.executable,
        "scan",
        "--config",
        str(effective_rules),
        "--json",
        "--quiet",
    ]
    # Semgrep CE requires --metrics=off; Opengrep v2.1+ has no telemetry or --metrics flag.
    if resolved_engine.name == "semgrep" and "--metrics=off" not in resolved_engine.extra_args:
        cmd.append("--metrics=off")
    cmd.extend(resolved_engine.extra_args)
    cmd.append(str(target))

    env = os.environ.copy()
    env["SEMGREP_SEND_METRICS"] = "off"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    env["OPENGREP_SEND_METRICS"] = "off"
    env["PYTHONUTF8"] = "1"

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=timeout,
            check=False,
        )

        if proc.returncode != 0:
            stderr = (proc.stderr or proc.stdout or "").strip()
            return ScannerResult(
                tool="sast",
                engine=resolved_engine.name,
                status="error",
                error=f"{resolved_engine.name} exited with code {proc.returncode}: {stderr}",
            )

        raw_text = (proc.stdout or "").strip()
        if not raw_text:
            findings: list[Finding] = []
        else:
            parsed = json.loads(raw_text)
            findings = parse_sast_json(parsed, engine=resolved_engine.name, root=target)

        return ScannerResult(
            tool="sast",
            engine=resolved_engine.name,
            status="ok",
            findings=findings,
        )
    except (OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError) as exc:
        return ScannerResult(
            tool="sast",
            engine=resolved_engine.name,
            status="error",
            error=f"{resolved_engine.name} execution failed: {exc}",
        )
