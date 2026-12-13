"""Trivy filesystem runner (vulnerabilities + misconfigurations) and JSON parser.

Offline-friendly flags supported by Trivy:
  - ``--offline-scan``    : do not issue external API requests to identify dependencies.
  - ``--skip-db-update``  : use the locally cached vulnerability DB without contacting the registry.
  - ``--skip-check-update`` (optional on newer Trivy builds): skip downloading misconfig check bundles.

Pass ``offline=True`` (or CLI ``--offline`` / env ``SECSCAN_OFFLINE=1``) to enable
``--offline-scan`` and ``--skip-db-update`` when running with a pre-populated Trivy cache.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any

from ..engines import EngineInfo, find_trivy
from ..model import Finding, ScannerResult, compute_fingerprint, normalize_path


def _extract_misconfig_snippet(item: dict[str, Any]) -> str:
    cause = item.get("CauseMetadata")
    if isinstance(cause, dict):
        code = cause.get("Code")
        if isinstance(code, dict):
            lines = code.get("Lines")
            if isinstance(lines, list):
                contents = [
                    str(entry.get("Content") or "")
                    for entry in lines
                    if isinstance(entry, dict) and entry.get("IsCause")
                ]
                joined = " ".join(c.strip() for c in contents if c.strip())
                if joined:
                    return joined
    return str(item.get("Title") or item.get("Message") or item.get("ID") or "")


def parse_trivy_json(data: Any, root: Path | None = None) -> list[Finding]:
    """Parse Trivy JSON output (``trivy fs --scanners vuln,misconfig --format json``)."""
    if data is None:
        return []
    if not isinstance(data, dict):
        raise ValueError(f"Expected Trivy JSON object, got {type(data).__name__}")

    results = data.get("Results")
    if not results:
        return []
    if not isinstance(results, list):
        raise ValueError("Expected Trivy 'Results' field to be a list")

    findings: list[Finding] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        target_path = normalize_path(str(result.get("Target") or ""), root=root)

        vulns = result.get("Vulnerabilities") or []
        if isinstance(vulns, list):
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                rule_id = str(vuln.get("VulnerabilityID") or "TRIVY-VULN")
                severity = str(vuln.get("Severity") or "UNKNOWN").strip().upper()
                pkg_name = str(vuln.get("PkgName") or "unknown-pkg")
                installed = str(vuln.get("InstalledVersion") or "")
                fixed = str(vuln.get("FixedVersion") or "").strip()
                fix_available = bool(fixed)
                title = str(vuln.get("Title") or vuln.get("Description") or "Vulnerable dependency").strip()
                if len(title) > 200:
                    title = f"{title[:197]}..."

                pkg_label = f"{pkg_name}=={installed}" if installed else pkg_name
                fix_note = f" (fix: {fixed})" if fix_available else " (no fix available)"
                message = f"{pkg_label}: {title}{fix_note}"

                snippet = f"{pkg_name}@{installed}"
                fingerprint = compute_fingerprint("trivy", rule_id, target_path, snippet)
                findings.append(
                    Finding(
                        tool="trivy",
                        rule_id=rule_id,
                        severity=severity,
                        path=target_path,
                        line=0,
                        message=message,
                        fingerprint=fingerprint,
                        fix_available=fix_available,
                        scanner_engine="trivy",
                    )
                )

        misconfigs = result.get("Misconfigurations") or []
        if isinstance(misconfigs, list):
            for misconfig in misconfigs:
                if not isinstance(misconfig, dict):
                    continue
                status = str(misconfig.get("Status") or "FAIL").strip().upper()
                if status == "PASS":
                    continue
                rule_id = str(misconfig.get("ID") or misconfig.get("AVDID") or "TRIVY-MISCONFIG")
                severity = str(misconfig.get("Severity") or "UNKNOWN").strip().upper()
                resolution = str(misconfig.get("Resolution") or "").strip()
                fix_available = bool(resolution)
                cause = misconfig.get("CauseMetadata")
                line = 0
                if isinstance(cause, dict):
                    line = int(cause.get("StartLine") or 0)

                title = str(misconfig.get("Title") or misconfig.get("Message") or "Misconfiguration").strip()
                message = f"{title} ({resolution})" if resolution else title
                snippet = _extract_misconfig_snippet(misconfig)
                fingerprint = compute_fingerprint("trivy", rule_id, target_path, snippet)
                findings.append(
                    Finding(
                        tool="trivy",
                        rule_id=rule_id,
                        severity=severity,
                        path=target_path,
                        line=line,
                        message=message,
                        fingerprint=fingerprint,
                        fix_available=fix_available,
                        scanner_engine="trivy",
                    )
                )

    return findings


def run_trivy(
    target: Path,
    *,
    engine: EngineInfo | None = None,
    offline: bool | None = None,
    timeout: int = 300,
) -> ScannerResult:
    """Run ``trivy fs --scanners vuln,misconfig --format json`` against ``target``."""
    resolved_engine = engine or find_trivy()
    if not resolved_engine.available or resolved_engine.executable is None:
        return ScannerResult(
            tool="trivy",
            engine="trivy",
            status="missing",
            error="trivy executable not found on PATH",
        )

    use_offline = offline if offline is not None else os.environ.get("SECSCAN_OFFLINE") == "1"

    tmp_report: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix="secscan-trivy-", suffix=".json", delete=False
        ) as tmp_fh:
            tmp_report = Path(tmp_fh.name)

        cmd: list[str] = [
            resolved_engine.executable,
            "fs",
            "--scanners",
            "vuln,misconfig",
            "--format",
            "json",
            "--output",
            str(tmp_report),
            "--quiet",
            "--exit-code",
            "0",
        ]
        if use_offline:
            cmd.extend(["--offline-scan", "--skip-db-update"])
        trivy_cfg = target / "trivy.yaml"
        if trivy_cfg.is_file():
            cmd.extend(["--config", str(trivy_cfg)])
        cmd.append(str(target))

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

        if proc.returncode != 0:
            stderr = (proc.stderr or proc.stdout or "").strip()
            return ScannerResult(
                tool="trivy",
                engine="trivy",
                status="error",
                error=f"trivy exited with code {proc.returncode}: {stderr}",
            )

        raw_text = tmp_report.read_text(encoding="utf-8").strip() if tmp_report.is_file() else ""
        if not raw_text:
            findings: list[Finding] = []
        else:
            parsed = json.loads(raw_text)
            findings = parse_trivy_json(parsed, root=target)

        return ScannerResult(
            tool="trivy",
            engine="trivy",
            status="ok",
            findings=findings,
        )
    except (OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError) as exc:
        return ScannerResult(
            tool="trivy",
            engine="trivy",
            status="error",
            error=f"trivy execution failed: {exc}",
        )
    finally:
        if tmp_report is not None:
            try:
                tmp_report.unlink(missing_ok=True)
            except OSError:
                pass
