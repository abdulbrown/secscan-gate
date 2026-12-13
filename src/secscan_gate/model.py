"""Data models and deterministic fingerprinting/redaction helpers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
from pathlib import Path
import re
from typing import Any


_WHITESPACE_RE = re.compile(r"\s+")


def normalize_path(path: str, root: Path | None = None) -> str:
    """Return a stable, forward-slash path relative to ``root`` when possible."""
    if not path:
        return ""
    raw = path.replace("\\", "/")
    if root is not None:
        try:
            resolved_root = root.resolve()
            candidate = Path(path)
            if not candidate.is_absolute():
                candidate = resolved_root / candidate
            rel = candidate.resolve().relative_to(resolved_root)
            raw = rel.as_posix()
        except (OSError, ValueError):
            pass
    while raw.startswith("./"):
        raw = raw[2:]
    return raw


def normalize_snippet(snippet: str) -> str:
    """Normalise a matched code/content snippet so minor formatting changes keep fingerprints stable."""
    if not snippet:
        return ""
    return _WHITESPACE_RE.sub(" ", snippet.strip())


def compute_fingerprint(tool: str, rule_id: str, path: str, snippet: str) -> str:
    """Compute SHA-256 fingerprint of ``tool|rule_id|path|normalised snippet`` (excludes line number)."""
    payload = "|".join(
        [
            tool.strip().lower(),
            rule_id.strip(),
            normalize_path(path),
            normalize_snippet(snippet),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def redact_secret(value: str) -> str:
    """Redact a secret value to its first 4 characters plus an ellipsis (never exposing full short values)."""
    if not value:
        return ""
    if len(value) <= 4:
        return "****\u2026"
    return f"{value[:4]}\u2026"


@dataclass(frozen=True)
class Finding:
    """Single normalised security finding from any supported scanner."""

    tool: str
    rule_id: str
    severity: str
    path: str
    line: int
    message: str
    fingerprint: str
    fix_available: bool = False
    scanner_engine: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScannerResult:
    """Outcome of running one scanner tool."""

    tool: str
    engine: str
    status: str  # "ok", "missing", "error"
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "engine": self.engine,
            "status": self.status,
            "findings_count": len(self.findings),
            "error": self.error,
        }


@dataclass(frozen=True)
class EvaluatedFinding:
    """A Finding paired with its policy decision and any matching exception state."""

    finding: Finding
    policy_action: str  # "block", "warn", "ignore"
    effective_action: str  # "block", "warn", "ignore", "excepted"
    exception_status: str | None = None  # None, "applied", "expired", "invalid"
    exception_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = self.finding.to_dict()
        data.update(
            {
                "policy_action": self.policy_action,
                "effective_action": self.effective_action,
                "exception_status": self.exception_status,
                "exception_note": self.exception_note,
            }
        )
        return data
