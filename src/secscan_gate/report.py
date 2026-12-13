"""Report writers: verdict.json, results.sarif (SARIF 2.1.0), and summary.md."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from . import __version__
from .exceptions import ExceptionSet
from .model import EvaluatedFinding, ScannerResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"

_TOOL_INFO_URI = {
    "gitleaks": "https://github.com/gitleaks/gitleaks",
    "trivy": "https://github.com/aquasecurity/trivy",
    "opengrep": "https://github.com/opengrep/opengrep",
    "semgrep": "https://github.com/semgrep/semgrep",
    "sast": "https://github.com/opengrep/opengrep",
}


@dataclass(frozen=True)
class GateReport:
    """Aggregated gate outcome ready for serialization."""

    verdict: str  # "pass", "block", "error"
    exit_code: int  # 0, 1, 2
    mode: str  # "local", "server", "ci"
    target: str
    scanner_results: list[ScannerResult]
    evaluated_findings: list[EvaluatedFinding]
    exceptions: ExceptionSet
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    )


def _sarif_level(ef: EvaluatedFinding) -> str:
    if ef.effective_action == "block":
        return "error"
    if ef.effective_action == "warn":
        return "warning"
    return "note"


def build_verdict_dict(report: GateReport) -> dict[str, Any]:
    """Build the JSON-serializable ``verdict.json`` payload."""
    blocked = [ef for ef in report.evaluated_findings if ef.effective_action == "block"]
    warned = [ef for ef in report.evaluated_findings if ef.effective_action == "warn"]
    excepted = [ef for ef in report.evaluated_findings if ef.effective_action == "excepted"]
    ignored = [ef for ef in report.evaluated_findings if ef.effective_action == "ignore"]

    return {
        "schema_version": "1.0",
        "gate_version": __version__,
        "verdict": report.verdict,
        "exit_code": report.exit_code,
        "mode": report.mode,
        "target": report.target,
        "generated_at": report.generated_at,
        "summary": {
            "total": len(report.evaluated_findings),
            "blocked": len(blocked),
            "warned": len(warned),
            "excepted": len(excepted),
            "ignored": len(ignored),
            "expired_exceptions": len(report.exceptions.expired),
            "invalid_exceptions": len(report.exceptions.invalid),
        },
        "scanners": [sr.to_dict() for sr in report.scanner_results],
        "warnings": list(report.warnings),
        "errors": list(report.errors),
        "expired_exceptions": [e.to_dict() for e in report.exceptions.expired.values()],
        "invalid_exceptions": [e.to_dict() for e in report.exceptions.invalid],
        "findings": [ef.to_dict() for ef in report.evaluated_findings],
    }


def build_sarif_dict(report: GateReport) -> dict[str, Any]:
    """Build a SARIF 2.1.0 document with one run per scanner tool."""
    findings_by_tool: dict[str, list[EvaluatedFinding]] = {}
    for ef in report.evaluated_findings:
        findings_by_tool.setdefault(ef.finding.tool, []).append(ef)

    runs: list[dict[str, Any]] = []
    seen_tools: set[str] = set()

    for sr in report.scanner_results:
        seen_tools.add(sr.tool)
        tool_findings = findings_by_tool.get(sr.tool, [])
        driver_name = sr.engine or sr.tool
        info_uri = _TOOL_INFO_URI.get(driver_name, _TOOL_INFO_URI.get(sr.tool, ""))

        rules_map: dict[str, dict[str, Any]] = {}
        sarif_results: list[dict[str, Any]] = []

        for ef in tool_findings:
            f = ef.finding
            if f.rule_id not in rules_map:
                rules_map[f.rule_id] = {
                    "id": f.rule_id,
                    "shortDescription": {"text": f"{sr.tool}: {f.rule_id}"},
                }

            artifact_uri = f.path or "UNKNOWN"
            phys_loc: dict[str, Any] = {
                "artifactLocation": {"uri": artifact_uri},
            }
            if f.line and f.line >= 1:
                phys_loc["region"] = {"startLine": f.line}

            msg_text = f.message
            if ef.exception_note:
                msg_text = f"{msg_text} [{ef.exception_note}]"

            result_obj: dict[str, Any] = {
                "ruleId": f.rule_id,
                "level": _sarif_level(ef),
                "message": {"text": msg_text},
                "locations": [{"physicalLocation": phys_loc}],
                "partialFingerprints": {
                    "secscanGateFingerprint/v1": f.fingerprint,
                },
                "properties": {
                    "tool": f.tool,
                    "severity": f.severity,
                    "fixAvailable": f.fix_available,
                    "policyAction": ef.policy_action,
                    "effectiveAction": ef.effective_action,
                },
            }
            if ef.exception_status:
                result_obj["properties"]["exceptionStatus"] = ef.exception_status
            if ef.exception_note:
                result_obj["properties"]["exceptionNote"] = ef.exception_note
            if ef.effective_action == "excepted":
                result_obj["suppressions"] = [
                    {
                        "kind": "external",
                        "justification": ef.exception_note or "Accepted via .secscan-exceptions.toml",
                    }
                ]
            sarif_results.append(result_obj)

        driver: dict[str, Any] = {
            "name": driver_name,
            "version": __version__,
            "rules": list(rules_map.values()),
        }
        if info_uri:
            driver["informationUri"] = info_uri

        run_obj: dict[str, Any] = {
            "automationDetails": {"id": f"secscan-gate/{sr.tool}"},
            "tool": {"driver": driver},
            "results": sarif_results,
            "invocations": [
                {
                    "executionSuccessful": sr.status == "ok",
                    "toolExecutionNotifications": (
                        [{"level": "error", "message": {"text": sr.error}}]
                        if sr.error
                        else []
                    ),
                }
            ],
        }
        runs.append(run_obj)

    # Include any orphaned findings if caller supplied findings without matching ScannerResult.
    for tool_name, tool_findings in findings_by_tool.items():
        if tool_name in seen_tools:
            continue
        runs.append(
            {
                "automationDetails": {"id": f"secscan-gate/{tool_name}"},
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": __version__,
                        "rules": [
                            {"id": rid, "shortDescription": {"text": f"{tool_name}: {rid}"}}
                            for rid in dict.fromkeys(ef.finding.rule_id for ef in tool_findings)
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": ef.finding.rule_id,
                        "level": _sarif_level(ef),
                        "message": {"text": ef.finding.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": ef.finding.path or "UNKNOWN"},
                                    **(
                                        {"region": {"startLine": ef.finding.line}}
                                        if ef.finding.line >= 1
                                        else {}
                                    ),
                                }
                            }
                        ],
                        "partialFingerprints": {
                            "secscanGateFingerprint/v1": ef.finding.fingerprint,
                        },
                    }
                    for ef in tool_findings
                ],
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": runs,
    }


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def build_summary_markdown(report: GateReport) -> str:
    """Build a concise human-readable Markdown summary for terminal and GitHub Step Summary."""
    verdict_label = {
        "pass": "PASS",
        "block": "BLOCKED",
        "error": "GATE ERROR",
    }.get(report.verdict, report.verdict.upper())

    blocked = [ef for ef in report.evaluated_findings if ef.effective_action == "block"]
    warned = [ef for ef in report.evaluated_findings if ef.effective_action == "warn"]
    excepted = [ef for ef in report.evaluated_findings if ef.effective_action == "excepted"]
    ignored = [ef for ef in report.evaluated_findings if ef.effective_action == "ignore"]

    lines: list[str] = [
        f"# SecScan Gate Report: {verdict_label}",
        "",
        f"- **Verdict:** `{report.verdict}` (exit code `{report.exit_code}`)",
        f"- **Mode:** `{report.mode}`",
        f"- **Target:** `{report.target}`",
        f"- **Generated (UTC):** `{report.generated_at}`",
        f"- **Counts:** {len(blocked)} blocked, {len(warned)} warned, {len(excepted)} excepted, {len(ignored)} ignored",
        "",
        "## Scanners",
        "",
        "| Tool | Engine | Status | Findings | Note |",
        "|---|---|---|---|---|",
    ]

    for sr in report.scanner_results:
        note = _md_escape(sr.error or "")
        lines.append(
            f"| `{sr.tool}` | `{sr.engine}` | `{sr.status}` | {len(sr.findings)} | {note} |"
        )

    if report.errors:
        lines.extend(["", "## Gate Errors", ""])
        for err in report.errors:
            lines.append(f"- {err}")

    if report.warnings:
        lines.extend(["", "## Gate Warnings", ""])
        for warn in report.warnings:
            lines.append(f"- {warn}")

    if report.evaluated_findings:
        lines.extend(
            [
                "",
                "## Findings",
                "",
                "| Action | Tool | Severity | Rule | Location | Message | Fingerprint | Notes |",
                "|---|---|---|---|---|---|---|---|",
            ]
        )
        for ef in report.evaluated_findings:
            f = ef.finding
            loc = f"`{f.path}:{f.line}`" if f.line >= 1 else f"`{f.path}`"
            note = _md_escape(ef.exception_note or "")
            lines.append(
                f"| `{ef.effective_action}` | `{f.tool}` | `{f.severity}` | `{_md_escape(f.rule_id)}` "
                f"| {loc} | {_md_escape(f.message)} | `{f.fingerprint[:12]}` | {note} |"
            )
    else:
        lines.extend(["", "## Findings", "", "No security findings detected."])

    if report.exceptions.expired or report.exceptions.invalid:
        lines.extend(["", "## Exception Issues", ""])
        for entry in report.exceptions.expired.values():
            lines.append(
                f"- **exception expired** for `{entry.fingerprint}` "
                f"(expired `{entry.expires}`, owner `{entry.owner}`): {entry.reason}"
            )
        for entry in report.exceptions.invalid:
            fp_label = f"`{entry.fingerprint}`" if entry.fingerprint else "(no fingerprint)"
            lines.append(f"- **exception invalid** for {fp_label}: {entry.issue}")

    lines.append("")
    return "\n".join(lines)


def write_reports(report: GateReport, out_dir: Path) -> dict[str, Path]:
    """Write ``verdict.json``, ``results.sarif``, and ``summary.md`` into ``out_dir``."""
    out_dir.mkdir(parents=True, exist_ok=True)

    verdict_path = out_dir / "verdict.json"
    sarif_path = out_dir / "results.sarif"
    summary_path = out_dir / "summary.md"

    verdict_path.write_text(
        json.dumps(build_verdict_dict(report), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    sarif_path.write_text(
        json.dumps(build_sarif_dict(report), indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    summary_path.write_text(
        build_summary_markdown(report),
        encoding="utf-8",
    )

    return {
        "verdict": verdict_path,
        "sarif": sarif_path,
        "summary": summary_path,
    }
