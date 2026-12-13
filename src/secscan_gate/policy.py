"""Policy loading and per-finding decision logic."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import tomllib

from .model import Finding

VALID_ACTIONS = frozenset({"block", "warn", "ignore"})


@dataclass(frozen=True)
class Policy:
    """Gate policy decisions for each scanner and severity."""

    gitleaks_default: str = "block"
    trivy_critical: str = "block"
    trivy_high_with_fix: str = "block"
    trivy_high_without_fix: str = "warn"
    trivy_medium: str = "warn"
    trivy_low: str = "ignore"
    trivy_unknown: str = "warn"
    sast_error: str = "block"
    sast_warning: str = "warn"
    sast_info: str = "ignore"


def _validate_action(value: object, field_name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Policy field '{field_name}' must be a string, got {type(value).__name__}")
    normalised = value.strip().lower()
    if normalised not in VALID_ACTIONS:
        raise ValueError(
            f"Policy field '{field_name}' has invalid action '{value}'; expected one of {sorted(VALID_ACTIONS)}"
        )
    return normalised


def default_policy_path() -> Path:
    """Return the repository default ``gate-policy.toml`` path."""
    return Path(__file__).resolve().parents[2] / "gate-policy.toml"


def load_policy(path: Path | None = None) -> Policy:
    """Load gate policy from TOML.

    If ``path`` is explicitly supplied, missing or invalid files raise an error.
    If ``path`` is ``None``, tries the bundled ``gate-policy.toml`` and falls back to built-in defaults.
    """
    if path is None:
        candidate = default_policy_path()
        if not candidate.is_file():
            return Policy()
        policy_path = candidate
    else:
        policy_path = path
        if not policy_path.is_file():
            raise FileNotFoundError(f"Policy file not found: {policy_path}")

    raw = tomllib.loads(policy_path.read_text(encoding="utf-8-sig"))

    gitleaks_cfg = raw.get("gitleaks", {})
    trivy_cfg = raw.get("trivy", {})
    sast_cfg = raw.get("sast", {})

    if not isinstance(gitleaks_cfg, dict) or not isinstance(trivy_cfg, dict) or not isinstance(sast_cfg, dict):
        raise ValueError("Policy sections [gitleaks], [trivy], and [sast] must be TOML tables")

    defaults = Policy()
    return Policy(
        gitleaks_default=_validate_action(
            gitleaks_cfg.get("default_action", defaults.gitleaks_default), "gitleaks.default_action"
        ),
        trivy_critical=_validate_action(
            trivy_cfg.get("critical", defaults.trivy_critical), "trivy.critical"
        ),
        trivy_high_with_fix=_validate_action(
            trivy_cfg.get("high_with_fix", defaults.trivy_high_with_fix), "trivy.high_with_fix"
        ),
        trivy_high_without_fix=_validate_action(
            trivy_cfg.get("high_without_fix", defaults.trivy_high_without_fix), "trivy.high_without_fix"
        ),
        trivy_medium=_validate_action(
            trivy_cfg.get("medium", defaults.trivy_medium), "trivy.medium"
        ),
        trivy_low=_validate_action(
            trivy_cfg.get("low", defaults.trivy_low), "trivy.low"
        ),
        trivy_unknown=_validate_action(
            trivy_cfg.get("unknown", defaults.trivy_unknown), "trivy.unknown"
        ),
        sast_error=_validate_action(
            sast_cfg.get("error", defaults.sast_error), "sast.error"
        ),
        sast_warning=_validate_action(
            sast_cfg.get("warning", defaults.sast_warning), "sast.warning"
        ),
        sast_info=_validate_action(
            sast_cfg.get("info", defaults.sast_info), "sast.info"
        ),
    )


def decide_action(finding: Finding, policy: Policy) -> str:
    """Return ``'block'``, ``'warn'``, or ``'ignore'`` for a single finding."""
    tool = finding.tool.strip().lower()
    sev = finding.severity.strip().upper()

    if tool == "gitleaks":
        return policy.gitleaks_default

    if tool == "trivy":
        if sev == "CRITICAL":
            return policy.trivy_critical
        if sev == "HIGH":
            return policy.trivy_high_with_fix if finding.fix_available else policy.trivy_high_without_fix
        if sev == "MEDIUM":
            return policy.trivy_medium
        if sev == "LOW":
            return policy.trivy_low
        return policy.trivy_unknown

    if tool == "sast":
        if sev == "ERROR":
            return policy.sast_error
        if sev == "WARNING":
            return policy.sast_warning
        if sev == "INFO":
            return policy.sast_info
        return policy.sast_warning

    return "warn"
