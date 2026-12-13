"""Add repository src/ directory to sys.path so unittest discover works without PYTHONPATH."""

from __future__ import annotations

from pathlib import Path
import sys


def ensure_src_on_path() -> None:
    src = str(Path(__file__).resolve().parents[1] / "src")
    if src not in sys.path:
        sys.path.insert(0, src)
