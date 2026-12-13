"""Tiny clean sample application with no security findings."""

from __future__ import annotations

import ast
import os
import subprocess


def parse_literal(raw: str) -> object:
    """Safely parse a Python literal."""
    return ast.literal_eval(raw)


def list_directory(path: str) -> int:
    """Run a fixed command safely without a shell."""
    proc = subprocess.run(["python", "--version"], shell=False, check=False, capture_output=True)
    return proc.returncode


def get_runtime_setting() -> str:
    """Read configuration from the environment instead of hard-coding secrets."""
    return os.environ.get("APP_SETTING", "default")
