"""Locate external scanner binaries on PATH."""

from __future__ import annotations

from dataclasses import dataclass
import shutil


@dataclass(frozen=True)
class EngineInfo:
    """Resolved scanner executable metadata."""

    tool: str
    name: str
    executable: str | None
    extra_args: tuple[str, ...] = ()

    @property
    def available(self) -> bool:
        return self.executable is not None


def find_gitleaks(path_env: str | None = None) -> EngineInfo:
    """Locate the Gitleaks binary on PATH."""
    exe = shutil.which("gitleaks", path=path_env)
    return EngineInfo(tool="gitleaks", name="gitleaks", executable=exe)


def find_trivy(path_env: str | None = None) -> EngineInfo:
    """Locate the Trivy binary on PATH."""
    exe = shutil.which("trivy", path=path_env)
    return EngineInfo(tool="trivy", name="trivy", executable=exe)


def find_sast(path_env: str | None = None) -> EngineInfo:
    """Locate the SAST engine on PATH: prefer opengrep, fall back to semgrep (always --metrics=off)."""
    opengrep = shutil.which("opengrep", path=path_env)
    if opengrep:
        return EngineInfo(
            tool="sast",
            name="opengrep",
            executable=opengrep,
            extra_args=(),
        )
    semgrep = shutil.which("semgrep", path=path_env)
    if semgrep:
        return EngineInfo(
            tool="sast",
            name="semgrep",
            executable=semgrep,
            extra_args=("--metrics=off",),
        )
    return EngineInfo(
        tool="sast",
        name="opengrep",
        executable=None,
        extra_args=(),
    )


def locate_all_engines(path_env: str | None = None) -> dict[str, EngineInfo]:
    """Locate all three scanner engines."""
    return {
        "gitleaks": find_gitleaks(path_env=path_env),
        "trivy": find_trivy(path_env=path_env),
        "sast": find_sast(path_env=path_env),
    }
