"""Generate a random, obviously fake secret at runtime for demo and integration tests.

Never commit a real-looking secret to the repository. This helper writes a
syntactically valid fake token into a target directory (typically a temp copy
of tests/fixtures/vulnerable-app) so Gitleaks triggers during runtime testing
and the temporary file is deleted immediately afterwards.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import secrets
import shutil
import string
import tempfile

_ALPHABET = string.ascii_letters + string.digits


def generate_fake_token() -> str:
    """Build a random fake token matching Gitleaks' github-pat rule without embedding a literal prefix."""
    prefix = "".join(("g", "h", "p", "_"))
    body = "DEMO" + "".join(secrets.choice(_ALPHABET) for _ in range(32))
    return prefix + body


def write_fake_secret_file(target_dir: Path, filename: str = "demo_runtime_token.env") -> Path:
    """Write a runtime-generated fake token into ``target_dir / filename``."""
    target_dir.mkdir(parents=True, exist_ok=True)
    token = generate_fake_token()
    out_file = target_dir / filename
    out_file.write_text(f"DEMO_FAKE_TOKEN={token}\n", encoding="utf-8")
    return out_file


def create_vulnerable_temp_copy(source_dir: Path) -> Path:
    """Copy ``source_dir`` to a new temporary directory and inject a runtime fake token."""
    tmp_dir = Path(tempfile.mkdtemp(prefix="secscan-demo-"))
    shutil.copytree(source_dir, tmp_dir, dirs_exist_ok=True)
    write_fake_secret_file(tmp_dir)
    return tmp_dir


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Write a runtime-generated fake secret into a temporary test directory."
    )
    parser.add_argument("target_dir", type=Path, help="Existing temporary directory to write into.")
    parser.add_argument(
        "--filename",
        default="demo_runtime_token.env",
        help="Filename to create inside target_dir (default: demo_runtime_token.env).",
    )
    args = parser.parse_args()
    out_path = write_fake_secret_file(args.target_dir, filename=args.filename)
    print(f"Wrote runtime fake token fixture to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
