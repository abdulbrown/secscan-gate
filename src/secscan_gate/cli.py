"""Command-line interface for secscan-gate."""

from __future__ import annotations

import argparse
from datetime import date
from pathlib import Path
import sys
from typing import Callable, Sequence

from . import __version__
from .engines import EngineInfo, locate_all_engines
from .exceptions import ExceptionSet, apply_exceptions, load_exceptions
from .model import EvaluatedFinding, Finding, ScannerResult
from .policy import Policy, load_policy
from .report import GateReport, write_reports
from .runners.gitleaks import run_gitleaks
from .runners.sast import default_rules_dir, run_sast
from .runners.trivy import run_trivy

EXIT_PASS = 0
EXIT_BLOCK = 1
EXIT_ERROR = 2

RunnerSet = dict[str, Callable[..., ScannerResult]]


def evaluate_gate(
    *,
    mode: str,
    target: str,
    scanner_results: list[ScannerResult],
    policy: Policy,
    exceptions: ExceptionSet,
) -> GateReport:
    """Combine scanner outputs, policy, exceptions, and fail-closed mode rules into a GateReport."""
    warnings: list[str] = []
    errors: list[str] = []
    all_findings: list[Finding] = []

    fail_closed = mode in ("server", "ci")

    for sr in scanner_results:
        if sr.status == "ok":
            all_findings.extend(sr.findings)
            continue
        detail = sr.error or f"{sr.tool} failed with status '{sr.status}'"
        if fail_closed:
            errors.append(f"[{sr.tool}] {detail}")
        else:
            warnings.append(f"[{sr.tool}] {detail} (continuing in local mode)")

    evaluated: list[EvaluatedFinding] = apply_exceptions(all_findings, policy, exceptions)

    if exceptions.expired:
        for entry in exceptions.expired.values():
            warnings.append(
                f"exception expired for {entry.fingerprint[:12]} (expired {entry.expires}, owner {entry.owner})"
            )
    if exceptions.invalid:
        for entry in exceptions.invalid:
            warnings.append(f"exception invalid ({entry.fingerprint[:12] or 'no-fp'}): {entry.issue}")

    blocked_count = sum(1 for ef in evaluated if ef.effective_action == "block")

    if errors:
        verdict = "error"
        exit_code = EXIT_ERROR
    elif blocked_count > 0:
        verdict = "block"
        exit_code = EXIT_BLOCK
    else:
        verdict = "pass"
        exit_code = EXIT_PASS

    return GateReport(
        verdict=verdict,
        exit_code=exit_code,
        mode=mode,
        target=target,
        scanner_results=scanner_results,
        evaluated_findings=evaluated,
        exceptions=exceptions,
        warnings=warnings,
        errors=errors,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secscan-gate",
        description="Self-built CI/CD security gate wrapping Gitleaks, Trivy, and Opengrep/Semgrep.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a directory (and optionally a git commit range) and enforce policy.",
    )
    scan_parser.add_argument("path", help="Directory path to scan.")
    scan_parser.add_argument(
        "--mode",
        choices=("local", "server", "ci"),
        default="local",
        help="Enforcement mode. Missing/failing scanners exit 2 in server/ci, warn in local (default: local).",
    )
    scan_parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="Path to gate-policy.toml (defaults to bundled gate-policy.toml).",
    )
    scan_parser.add_argument(
        "--exceptions",
        type=Path,
        default=None,
        help="Path to .secscan-exceptions.toml (defaults to <path>/.secscan-exceptions.toml if present).",
    )
    scan_parser.add_argument(
        "--rules",
        type=Path,
        default=None,
        help="Path to SAST rules directory (defaults to bundled rules/).",
    )
    scan_parser.add_argument(
        "--out",
        type=Path,
        default=Path(".secscan"),
        help="Output directory for verdict.json, results.sarif, and summary.md (default: .secscan).",
    )
    scan_parser.add_argument(
        "--git-range",
        default=None,
        help="Git commit range passed to `gitleaks git --log-opts=<range>` (used by pre-push hook).",
    )
    scan_parser.add_argument(
        "--git-repo",
        type=Path,
        default=None,
        help="Git repository root for --git-range (defaults to <path>).",
    )
    scan_parser.add_argument(
        "--offline",
        action="store_true",
        default=False,
        help="Pass offline-friendly flags (--offline-scan --skip-db-update) to Trivy.",
    )
    return parser


def _write_error_report(
    *,
    mode: str,
    target: str,
    out_dir: Path,
    error_message: str,
) -> None:
    report = GateReport(
        verdict="error",
        exit_code=EXIT_ERROR,
        mode=mode,
        target=target,
        scanner_results=[],
        evaluated_findings=[],
        exceptions=ExceptionSet(),
        errors=[error_message],
    )
    try:
        write_reports(report, out_dir)
    except OSError:
        pass


def run_scan(
    args: argparse.Namespace,
    *,
    engines: dict[str, EngineInfo] | None = None,
    runners: RunnerSet | None = None,
    today: date | None = None,
) -> int:
    """Execute the ``scan`` subcommand and return its exit code (0, 1, or 2)."""
    target_path = Path(args.path).resolve()
    out_dir: Path = args.out

    if not target_path.exists():
        msg = f"Target path does not exist: {target_path}"
        print(f"secscan-gate ERROR: {msg}", file=sys.stderr)
        _write_error_report(mode=args.mode, target=str(target_path), out_dir=out_dir, error_message=msg)
        return EXIT_ERROR

    try:
        policy = load_policy(args.policy)
    except (OSError, ValueError) as exc:
        msg = f"Failed to load policy: {exc}"
        print(f"secscan-gate ERROR: {msg}", file=sys.stderr)
        _write_error_report(mode=args.mode, target=str(target_path), out_dir=out_dir, error_message=msg)
        return EXIT_ERROR

    exceptions_path: Path | None = args.exceptions
    if exceptions_path is not None:
        if not exceptions_path.is_file():
            msg = f"Exceptions file not found: {exceptions_path}"
            print(f"secscan-gate ERROR: {msg}", file=sys.stderr)
            _write_error_report(mode=args.mode, target=str(target_path), out_dir=out_dir, error_message=msg)
            return EXIT_ERROR
    else:
        candidate_exc = target_path / ".secscan-exceptions.toml"
        if candidate_exc.is_file():
            exceptions_path = candidate_exc

    try:
        exceptions = load_exceptions(exceptions_path, today=today)
    except (OSError, ValueError) as exc:
        msg = f"Failed to load exceptions: {exc}"
        print(f"secscan-gate ERROR: {msg}", file=sys.stderr)
        _write_error_report(mode=args.mode, target=str(target_path), out_dir=out_dir, error_message=msg)
        return EXIT_ERROR

    rules_dir = args.rules or default_rules_dir()
    resolved_engines = engines if engines is not None else locate_all_engines()

    gitleaks_fn = (runners or {}).get("gitleaks", run_gitleaks)
    trivy_fn = (runners or {}).get("trivy", run_trivy)
    sast_fn = (runners or {}).get("sast", run_sast)

    gitleaks_target = (args.git_repo.resolve() if args.git_repo else target_path)
    scanner_results = [
        gitleaks_fn(
            gitleaks_target,
            engine=resolved_engines.get("gitleaks"),
            log_opts=args.git_range,
        ),
        trivy_fn(
            target_path,
            engine=resolved_engines.get("trivy"),
            offline=args.offline,
        ),
        sast_fn(
            target_path,
            rules_dir=rules_dir,
            engine=resolved_engines.get("sast"),
        ),
    ]

    report = evaluate_gate(
        mode=args.mode,
        target=str(target_path),
        scanner_results=scanner_results,
        policy=policy,
        exceptions=exceptions,
    )
    paths = write_reports(report, out_dir)

    for warn in report.warnings:
        print(f"secscan-gate WARNING: {warn}", file=sys.stderr)
    for err in report.errors:
        print(f"secscan-gate ERROR: {err}", file=sys.stderr)

    blocked = sum(1 for ef in report.evaluated_findings if ef.effective_action == "block")
    warned = sum(1 for ef in report.evaluated_findings if ef.effective_action == "warn")
    excepted = sum(1 for ef in report.evaluated_findings if ef.effective_action == "excepted")
    print(
        f"secscan-gate {report.verdict.upper()} (mode={report.mode}, exit={report.exit_code}) | "
        f"blocked={blocked} warned={warned} excepted={excepted} | reports={paths['summary']}"
    )
    return report.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return run_scan(args)
    parser.print_help()
    return EXIT_ERROR
