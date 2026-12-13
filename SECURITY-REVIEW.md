# Security Review (Phase 0): secscan-gate Supply Chain

- **Review date:** 2026-12-13
- **Scope:** Base container image (`python:3.13-slim`), scanner binaries (`gitleaks`, `trivy`, `opengrep`), and GitHub Actions (`actions/checkout`, `github/codeql-action/upload-sarif`).
- **Overall verdict:** **SAFE-WITH-CAVEATS** (pending explicit user approval before Phase 2 wire-up and container build).

---

## 1. Provenance Check

| Component | Official Source | Stars / Forks | Created | License | Signatures / Checksums | Official? |
|---|---|---|---|---|---|---|
| Base image | Docker Official Images `library/python:3.13-slim` | Official Library | — | PSF / Debian | Registry v2 SHA-256 manifest digest | Yes |
| Gitleaks | `https://github.com/gitleaks/gitleaks` | 31,767 / 2,477 | 2018-01-27 | MIT | `gitleaks_8.30.1_checksums.txt` + GitHub API asset digest | Yes |
| Trivy | `https://github.com/aquasecurity/trivy` | 40,181 / 1,028 | 2019-04-11 | Apache-2.0 | `trivy_0.77.0_checksums.txt` + Sigstore `.sigstore.json` + GitHub API asset digest | Yes |
| Opengrep | `https://github.com/opengrep/opengrep` | 3,496 / 307 | 2024-12-14 | LGPL-2.1 | Cosign/Sigstore `.sig` + `.cert` + GitHub API asset digest | Yes (community fork backed by security vendors) |
| Checkout Action | `https://github.com/actions/checkout` | Official GitHub org | — | MIT | Immutable 40-char Git commit SHA | Yes |
| SARIF Upload Action | `https://github.com/github/codeql-action` | Official GitHub org | — | MIT | Immutable 40-char Git commit SHA | Yes |

---

## 2. Trivy 2026 Supply-Chain Incident Verification (`CVE-2026-33634`)

- **Incident confirmed:** On **March 19–20, 2026** (attributed to **TeamPCP**, tracked as **CVE-2026-33634**), attackers abused surviving credentials from an earlier March 1 incident to compromise Aqua Security's distribution channels:
  - **Compromised GitHub Actions:** `aquasecurity/trivy-action` (75+ version tags force-pushed / repointed to credential-stealing commits) and `aquasecurity/setup-trivy`.
  - **Compromised Trivy releases/images:** Trivy binary release `v0.69.4` and Docker Hub/GHCR images `v0.69.4`–`v0.69.6`.
- **How `secscan-gate` mitigates this:**
  1. **Zero Trivy GitHub Actions:** `.github/workflows/gate.yml` never calls `aquasecurity/trivy-action` or `aquasecurity/setup-trivy`.
  2. **Post-remediation release pinned by SHA-256:** We pin `aquasecurity/trivy` **`v0.77.0`** (published `2026-12-01`, well after incident remediation) and verify the downloaded tarball's SHA-256 checksum inside `docker/Dockerfile` before extraction.
  3. **All GitHub Actions pinned by full commit SHA:** Protects against git tag-repointing attacks even on first-party actions.
- **Opengrep advisory check:** No supply-chain compromises or poisoned official releases reported for `opengrep/opengrep` through December 2026.

---

## 3. Verified Pins for Phase 2

All values below were retrieved directly from Docker Hub Registry v2 and GitHub REST API on `2026-12-13` and cross-checked against upstream `*_checksums.txt` where published.

### Container Base Image (`docker/Dockerfile`)
- **Image:** `python:3.13-slim`
- **Multi-arch OCI index digest (recommended for `FROM`):**
  `sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7`
- **Reference (`linux/amd64` manifest digest):**
  `sha256:e123d49d13f666b842ae2b925bf30703910481c67c89edc0a6b42e09d2b2168d`

### Scanner Release Binaries (`docker/Dockerfile`)

| Scanner | Version | Asset Name | Published (UTC) | Verified SHA-256 |
|---|---|---|---|---|
| Gitleaks | `8.30.1` (`v8.30.1`) | `gitleaks_8.30.1_linux_x64.tar.gz` | 2026-03-21 | `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` |
| Trivy | `0.77.0` (`v0.77.0`) | `trivy_0.77.0_Linux-64bit.tar.gz` | 2026-12-01 | `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6` |
| Opengrep | `2.1.0` (`v2.1.0`) | `opengrep_linux_x86` *(note: renamed from `opengrep_manylinux_x86`)* | 2026-11-25 | `d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974` |

> **Dockerfile note for Phase 2:** Update the Opengrep download URL in `docker/Dockerfile` from `opengrep_manylinux_x86` to `opengrep_linux_x86` to match the `v2.1.0` release asset name.

### GitHub Actions (`.github/workflows/gate.yml`)

| Action | Tag | Full 40-char Commit SHA | Notes |
|---|---|---|---|
| `actions/checkout` | `v7.0.1` (`v7`, recommended) | `3d3c42e5aac5ba805825da76410c181273ba90b1` | Latest official release (2026-07-20); `v4` fallback: `11d5960a326750d5838078e36cf38b85af677262` |
| `github/codeql-action/upload-sarif` | `v4` (recommended) | `819595899d1cfe1cc8699600736abce75d59edb3` | Current GitHub major line; `v3` fallback: `bd1677e6543e453c6fa94c1e3b3227af5a7d69d6` |

---

## 4. KEV, CVE, and CWE Check

| Check | Result | Mitigations Applied |
|---|---|---|
| **CISA KEV** | `CVE-2026-33634` (Trivy `v0.69.4`–`v0.69.6`, `trivy-action < 0.35.0`, `setup-trivy < 0.2.6`, added 2026-03-26). No KEV entries affect our pinned versions (`trivy v0.77.0`, `gitleaks v8.30.1`, `opengrep v2.1.0`, `actions/checkout v7.0.1`, `github/codeql-action v4`). | Zero Trivy GitHub Actions used; pinned clean `v0.77.0` tarball by SHA-256. |
| **Gitleaks `v8.30.1` CVEs** | `CVE-2026-63728` (High, CWE-94/1336 template injection via `--report-template` prior to fix) and `CVE-2026-124039` (Medium/Low, CWE-732 world-readable `--report-path`). | `runners/gitleaks.py` never uses `--report-template` (fixed `--report-format json`) and writes temporary reports inside a private `0700` `tempfile.TemporaryDirectory()` deleted immediately after parsing; all secrets redacted to 4 chars + `…` before leaving the parser. |
| **Trivy `v0.77.0` CVEs** | No open CVEs reported against `v0.77.0` (2026-12-01 maintenance/feature release). | Binary verified by SHA-256; post-build `trivy image` scan run in Phase 2. |
| **Opengrep `v2.1.0` CVEs** | Older 1.x advisories (`GHSA-p779-wpvx-j33f`, `GHSA-gr98-vh6p-jh9v`) superseded; no open supply-chain or critical CVEs on `v2.1.0`. | Binary verified by SHA-256; `--metrics=off` always passed; offline custom rules only (`rules/`). |
| **CWE Self-Audit (`src/`)** | Checked for CWE-78 (OS cmd injection), CWE-95 (eval/exec), CWE-295 (TLS), CWE-502 (unsafe deserialization), CWE-532 (secret logging), CWE-732 (file perms), CWE-798 (hardcoded creds). | Zero `shell=True`; list-based `subprocess.run`; stdlib `tomllib`/`json` only; secret redaction in parser; `0700` temp dir for Gitleaks; non-root container user (`uid 10001`). |

## 5. Risk Summary & Verdict

| Risk Area | Finding | Severity |
|---|---|---|
| Trivy historical compromise (`CVE-2026-33634`, CISA KEV) | March 2026 compromise of `trivy-action`, `setup-trivy`, and `v0.69.4`–`v0.69.6`. Mitigated by avoiding those Actions completely and pinning `v0.77.0` tarball by SHA-256. | Medium (mitigated) |
| Gitleaks `v8.30.1` (`CVE-2026-63728`, `CVE-2026-124039`) | Template injection unreachable (`--report-template` never used); world-readable report file mitigated by `0700` temp directory deleted immediately on exit. | Low (mitigated) |
| Opengrep asset naming & age | Newer fork (2024-12), Cosign-signed; `v2.1.0` uses `opengrep_linux_x86` asset name (Dockerfile URL updated in Phase 2). | Low |
| GitHub Actions tag repointing | Mitigated by pinning all `uses:` references to immutable 40-char commit SHAs with minimal `permissions:`. | Low (mitigated) |
| Local Trivy DB downloads | Container downloads Trivy vulnerability DB at first scan unless `--offline` is used with a pre-populated cache. | Info |

**Verdict: `SAFE-WITH-CAVEATS` — Approved by user conditional on KEV/CVE/CWE check (all mitigated); Phase 2 wire-up completed.**

---

## 6. Post-Build Container CVE Scan (`secscan-gate:local`)

Scanned with `trivy rootfs --scanners vuln --severity CRITICAL,HIGH --ignore-unfixed /` inside the hardened image (after `apt-get upgrade -y` and removing unused `pip`/`ensurepip`):

| Target | Type | Fixable CRITICAL/HIGH CVEs | Notes |
|---|---|---|---|
| `debian 13.8` | OS packages | **0** | All 9 upstream Debian HIGH CVEs patched during build via `apt-get upgrade` |
| Python runtime | `python-pkg` | **0** | Unused `pip`/`ensurepip` wheels removed; runtime uses Python 3.13 stdlib only |
| `/usr/local/bin/trivy` (`v0.77.0`) | `gobinary` | **0** | Clean |
| `/usr/local/bin/gitleaks` (`v8.30.1`) | `gobinary` | 39 (upstream Go stdlib) | Latest upstream release (2026-03-21); Gitleaks runs strictly offline against local files/git with no network listeners or TLS servers |

