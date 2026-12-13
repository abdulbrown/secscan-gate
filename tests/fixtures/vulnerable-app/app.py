"""Intentionally vulnerable demo application for testing secscan-gate SAST rules.

NOTE: No secrets are stored in this file. Secret-detection tests inject a
runtime-generated fake token into a temporary copy via tests/helpers/fake_secret.py.
"""

from __future__ import annotations

import subprocess
import requests
import yaml


def run_shell_command(user_input: str) -> None:
    cmd = f"echo {user_input}"
    subprocess.run(cmd, shell=True, check=False)


def evaluate_expression(user_expr: str) -> object:
    return eval(user_expr)


def fetch_without_tls_verify(url: str) -> object:
    return requests.get(url, verify=False, timeout=5)


def load_untrusted_yaml(raw_yaml: str) -> object:
    return yaml.load(raw_yaml, Loader=yaml.Loader)


db_password = "demo-insecure-placeholder"
