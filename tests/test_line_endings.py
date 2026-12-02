"""Every tracked (or about-to-be-tracked) file must contain zero CR bytes."""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout


def repo_files() -> list[str]:
    out = _git("ls-files", "--cached", "--others", "--exclude-standard", "-z")
    return sorted({f for f in out.split("\0") if f and (ROOT / f).is_file()})


def test_repo_has_files() -> None:
    files = repo_files()
    assert "AGENTS.md" in files and "pyproject.toml" in files


def test_zero_cr_bytes() -> None:
    offenders = [f for f in repo_files() if b"\r" in (ROOT / f).read_bytes()]
    assert offenders == []


def test_gitattributes_forces_lf() -> None:
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n"


def test_core_autocrlf_disabled() -> None:
    assert _git("config", "--get", "core.autocrlf").strip() == "false"


def test_gitignore_excludes_generated_state() -> None:
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for pattern in ("artifacts/", ".venv/", "__pycache__/", "*.db"):
        assert pattern in lines
