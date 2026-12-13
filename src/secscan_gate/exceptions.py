"""Risk-acceptance exceptions loading and validation."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
import re
import tomllib
from typing import Any

from .model import EvaluatedFinding, Finding
from .policy import Policy, decide_action

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
REQUIRED_FIELDS = ("fingerprint", "reason", "owner", "expires")


@dataclass(frozen=True)
class ExceptionEntry:
    """Parsed exception record from ``.secscan-exceptions.toml``."""

    fingerprint: str
    reason: str
    owner: str
    expires: str
    valid: bool
    expired: bool
    issue: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "reason": self.reason,
            "owner": self.owner,
            "expires": self.expires,
            "valid": self.valid,
            "expired": self.expired,
            "issue": self.issue,
        }


@dataclass
class ExceptionSet:
    """Partitioned exceptions: active, expired, and invalid entries."""

    active: dict[str, ExceptionEntry] = field(default_factory=dict)
    expired: dict[str, ExceptionEntry] = field(default_factory=dict)
    invalid: list[ExceptionEntry] = field(default_factory=list)
    invalid_by_fingerprint: dict[str, ExceptionEntry] = field(default_factory=dict)


def _clean_str(value: object) -> str:
    if isinstance(value, str):
        return value.strip()
    return ""


def _parse_expiry(raw_expires: object) -> tuple[str, date | None, str | None]:
    if isinstance(raw_expires, date) and not isinstance(raw_expires, datetime):
        return raw_expires.isoformat(), raw_expires, None
    if not isinstance(raw_expires, str):
        return "", None, "expires must be a YYYY-MM-DD string"
    text = raw_expires.strip()
    if not _ISO_DATE_RE.match(text):
        return text, None, f"expires '{text}' is not in YYYY-MM-DD format"
    try:
        parsed = date.fromisoformat(text)
    except ValueError:
        return text, None, f"expires '{text}' is not a valid calendar date"
    return text, parsed, None


def load_exceptions(path: Path | None, today: date | None = None) -> ExceptionSet:
    """Load and validate risk-acceptance exceptions from TOML.

    An entry must have non-empty ``fingerprint``, ``reason``, ``owner``, and a valid
    ``YYYY-MM-DD`` ``expires`` date that is today or in the future.
    Incomplete or expired entries do not suppress findings and are tracked for reporting.
    """
    result = ExceptionSet()
    if path is None or not path.is_file():
        return result

    ref_date = today or datetime.now(timezone.utc).date()

    raw = tomllib.loads(path.read_text(encoding="utf-8-sig"))

    entries = raw.get("exceptions", [])
    if not isinstance(entries, list):
        raise ValueError("Exceptions file must define [[exceptions]] as a list of tables")

    for idx, item in enumerate(entries, start=1):
        if not isinstance(item, dict):
            result.invalid.append(
                ExceptionEntry(
                    fingerprint="",
                    reason="",
                    owner="",
                    expires="",
                    valid=False,
                    expired=False,
                    issue=f"entry #{idx} is not a TOML table",
                )
            )
            continue

        fp = _clean_str(item.get("fingerprint"))
        reason = _clean_str(item.get("reason"))
        owner = _clean_str(item.get("owner"))
        expires_raw = item.get("expires")
        expires_str, expiry_date, expiry_err = _parse_expiry(expires_raw)

        missing: list[str] = []
        if not fp:
            missing.append("fingerprint")
        if not reason:
            missing.append("reason")
        if not owner:
            missing.append("owner")
        if expires_raw is None or (isinstance(expires_raw, str) and not expires_raw.strip()):
            missing.append("expires")

        if missing or expiry_err:
            issues: list[str] = []
            if missing:
                issues.append(f"missing required fields: {', '.join(missing)}")
            if expiry_err and "expires" not in missing:
                issues.append(expiry_err)
            entry = ExceptionEntry(
                fingerprint=fp,
                reason=reason,
                owner=owner,
                expires=expires_str,
                valid=False,
                expired=False,
                issue="; ".join(issues),
            )
            result.invalid.append(entry)
            if fp and fp not in result.invalid_by_fingerprint:
                result.invalid_by_fingerprint[fp] = entry
            continue

        assert expiry_date is not None
        if expiry_date < ref_date:
            entry = ExceptionEntry(
                fingerprint=fp,
                reason=reason,
                owner=owner,
                expires=expires_str,
                valid=False,
                expired=True,
                issue=f"exception expired on {expires_str}",
            )
            result.expired[fp] = entry
            continue

        entry = ExceptionEntry(
            fingerprint=fp,
            reason=reason,
            owner=owner,
            expires=expires_str,
            valid=True,
            expired=False,
            issue=None,
        )
        result.active[fp] = entry

    return result


def apply_exceptions(
    findings: list[Finding],
    policy: Policy,
    exceptions: ExceptionSet,
) -> list[EvaluatedFinding]:
    """Apply policy rules and risk-acceptance exceptions to findings."""
    evaluated: list[EvaluatedFinding] = []
    for finding in findings:
        policy_action = decide_action(finding, policy)
        fp = finding.fingerprint

        if fp in exceptions.active:
            entry = exceptions.active[fp]
            evaluated.append(
                EvaluatedFinding(
                    finding=finding,
                    policy_action=policy_action,
                    effective_action="excepted",
                    exception_status="applied",
                    exception_note=(
                        f"excepted by {entry.owner} until {entry.expires}: {entry.reason}"
                    ),
                )
            )
        elif fp in exceptions.expired:
            entry = exceptions.expired[fp]
            evaluated.append(
                EvaluatedFinding(
                    finding=finding,
                    policy_action=policy_action,
                    effective_action=policy_action,
                    exception_status="expired",
                    exception_note=(
                        f"exception expired on {entry.expires} (owner: {entry.owner})"
                    ),
                )
            )
        elif fp in exceptions.invalid_by_fingerprint:
            entry = exceptions.invalid_by_fingerprint[fp]
            evaluated.append(
                EvaluatedFinding(
                    finding=finding,
                    policy_action=policy_action,
                    effective_action=policy_action,
                    exception_status="invalid",
                    exception_note=f"exception invalid: {entry.issue}",
                )
            )
        else:
            evaluated.append(
                EvaluatedFinding(
                    finding=finding,
                    policy_action=policy_action,
                    effective_action=policy_action,
                    exception_status=None,
                    exception_note=None,
                )
            )
    return evaluated
