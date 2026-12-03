"""Every tracked (or about-to-be-tracked) file must contain zero CR bytes, except real PNG images."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout


def repo_files() -> list[str]:
    out = _git("ls-files", "--cached", "--others", "--exclude-standard", "-z")
    return sorted({f for f in out.split("\0") if f and (ROOT / f).is_file()})


def has_forbidden_cr(name: str, data: bytes) -> bool:
    """The PNG signature itself contains a CR, so a `.png` file that starts with it is exempt."""
    if Path(name).suffix.lower() == ".png" and data.startswith(PNG_SIGNATURE):
        return False
    return b"\r" in data


def test_repo_has_files() -> None:
    files = repo_files()
    assert "AGENTS.md" in files and "pyproject.toml" in files


def test_zero_cr_bytes() -> None:
    offenders = [f for f in repo_files() if has_forbidden_cr(f, (ROOT / f).read_bytes())]
    assert offenders == []


@pytest.mark.parametrize(
    ("name", "data", "forbidden"),
    [
        ("docs/shot.png", PNG_SIGNATURE + b"\r\n", False),
        ("docs/shot.png", b"text\r\n", True),
        ("docs/shot.png", PNG_SIGNATURE[:-1] + b"\r", True),
        ("docs/shot.PNG", PNG_SIGNATURE, False),
        ("docs/shot.png", b"x" + PNG_SIGNATURE, True),
        ("docs/notes.md", PNG_SIGNATURE, True),
        ("docs/shot.png.txt", PNG_SIGNATURE, True),
        ("docs/shot.jpg", PNG_SIGNATURE, True),
        ("docs/notes.md", b"text\r\n", True),
        ("docs/notes.md", b"text\n", False),
    ],
)
def test_only_real_png_files_may_contain_cr(name: str, data: bytes, forbidden: bool) -> None:
    assert has_forbidden_cr(name, data) is forbidden


def test_tracked_png_files_have_png_signature() -> None:
    pngs = {f for f in repo_files() if Path(f).suffix.lower() == ".png"}
    assert {
        "docs/screenshots/eval-lab-case-trace.png",
        "docs/screenshots/eval-lab-defect-sim.png",
        "docs/screenshots/eval-lab-gates-proofs.png",
    } <= pngs
    assert [f for f in sorted(pngs) if not (ROOT / f).read_bytes().startswith(PNG_SIGNATURE)] == []


def test_gitattributes_forces_lf_and_keeps_png_binary() -> None:
    assert (ROOT / ".gitattributes").read_bytes() == b"* text=auto eol=lf\n*.png binary\n"


def test_core_autocrlf_disabled() -> None:
    assert _git("config", "--get", "core.autocrlf").strip() == "false"


def test_gitignore_excludes_generated_state() -> None:
    lines = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    for pattern in ("artifacts/", ".venv/", "__pycache__/", "*.db"):
        assert pattern in lines
