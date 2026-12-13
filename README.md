# secscan-gate

A self-built, stdlib-only Python CI/CD security gate wrapping **Gitleaks** (secrets), **Trivy** (dependencies and misconfigurations), and **Opengrep** (SAST with custom offline rules; Semgrep CE accepted locally as a fallback with `--metrics=off`).

## Three Enforcement Points

1. **Developer workstation (`hooks/pre-push`)**
   - Repo-local pre-push hook chained after the global pre-push guard.
   - Scans the pushed commit range for secrets (`gitleaks git --log-opts=<range>`) and a clean `git archive` export of the pushed commit for dependencies, misconfigurations, and SAST issues.
   - Missing/crashing scanners produce warnings in `--mode local`.
2. **Self-hosted Git server (`server/pre-receive`)**
   - Server-side `pre-receive` hook running inside a bare Git repository in WSL `mcpdock` over `ext::` transport (`protocol.ext.allow=user` scoped strictly to that repo).
   - Cannot be bypassed with `--no-verify`. Runs the container image in `--mode server` (fail closed).
3. **GitHub Actions (`.github/workflows/gate.yml`)**
   - Builds and runs the exact same container image on every `push` and `pull_request` (never `pull_request_target`).
   - Uploads `results.sarif` (SARIF 2.1.0, one run per tool) to GitHub Code Scanning and posts `summary.md` to `$GITHUB_STEP_SUMMARY`.
   - Includes a `demo-block` job that generates a random fake token at runtime into a temporary copy of `tests/fixtures/vulnerable-app` and asserts that the gate exits `1` with findings from all three tools.

## Quick Start

Requires Python 3.11+ (stdlib only — no `pip install` needed).

```powershell
# PowerShell (Windows)
$env:PYTHONPATH = "src"
python -m secscan_gate --help
python -m secscan_gate scan tests\fixtures\clean-app --mode local
```

```bash
# Container (after Phase 2 image build)
docker run --rm -v "$(pwd):/src:ro" -v "$(pwd)/.secscan:/out" \
  secscan-gate:local scan /src --mode ci --out /out
```

Reports are written to `.secscan/` (or `--out <dir>`):
- `verdict.json` — machine-readable verdict, scanner status, counts, and findings
- `results.sarif` — SARIF 2.1.0 with one run per tool
- `summary.md` — Markdown report for terminal review and `$GITHUB_STEP_SUMMARY`

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Pass (no blocking findings, no fatal gate errors) |
| `1` | Blocked by policy |
| `2` | Gate error (invalid config/path, or missing/crashing scanner in `server` or `ci` mode) |

## Policy (`gate-policy.toml`)

- **Gitleaks**: any secret finding blocks. Raw secrets are never stored in reports; values are redacted to the first 4 characters plus `…`.
- **Trivy**: `CRITICAL` blocks; `HIGH` blocks when a fix is available, otherwise warns; `MEDIUM` warns; `LOW` is ignored.
- **SAST (`rules/`)**: `ERROR` blocks; `WARNING` warns; `INFO` is ignored.
- Offline Trivy scans can pass `--offline` (or `SECSCAN_OFFLINE=1`) to add `--offline-scan --skip-db-update` when a local Trivy DB cache is present.

## Risk-Acceptance Exceptions (`.secscan-exceptions.toml`)

Copy `.secscan-exceptions.example.toml` to `.secscan-exceptions.toml` in a target repo (or pass `--exceptions <file>`). Every entry requires four non-empty fields:

```toml
[[exceptions]]
fingerprint = "<sha256-from-verdict-json>"
reason = "Why the risk is temporarily accepted"
owner = "owner@example.com"
expires = "2026-12-31"
```

Fingerprints are computed as `SHA-256(tool|rule_id|path|normalised snippet)` without line numbers, so they survive edits above the finding. Incomplete or expired exceptions do not suppress findings and are explicitly flagged in reports (e.g., `exception expired`).

## Supply-Chain Pinning

Before building the container or running GitHub Actions (Phase 2), replace every `REPLACE_FROM_SECURITY_REVIEW` placeholder in `docker/Dockerfile` and `.github/workflows/gate.yml` with verified digests, SHA-256 checksums, and full commit SHAs from `SECURITY-REVIEW.md`.
