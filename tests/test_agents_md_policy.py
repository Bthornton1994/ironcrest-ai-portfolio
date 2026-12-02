"""AGENTS.md must carry both directives verbatim, exactly once each."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

DIRECTIVES = (
    "Cut taglines, helper text and secondary labels. If a screen needs them to make sense, fix the layout.",
    "Make the best decision that will elevate all three: the user experience (UX), developer experience (DX), "
    "and agent experience (AX) always, without breaking anything.",
)


def policy_problems(text: str) -> list[str]:
    problems = []
    for directive in DIRECTIVES:
        n = text.count(directive)
        if n != 1:
            problems.append(f"expected exactly 1 occurrence, found {n}: {directive[:40]}...")
    if "\r" in text:
        problems.append("CR line endings")
    return problems


def test_agents_md_has_both_directives_exactly_once() -> None:
    text = (ROOT / "AGENTS.md").read_bytes().decode("utf-8")
    assert policy_problems(text) == []


def test_only_root_agents_md_exists() -> None:
    found = [p.relative_to(ROOT).as_posix() for p in ROOT.rglob("AGENTS.md") if ".venv" not in p.parts]
    assert found == ["AGENTS.md"]


GOOD = "# AGENTS\n\n- " + DIRECTIVES[0] + "\n- " + DIRECTIVES[1] + "\n"


@pytest.mark.parametrize(
    "mutated",
    [
        pytest.param(GOOD.replace(DIRECTIVES[0], ""), id="first-missing"),
        pytest.param(GOOD.replace(DIRECTIVES[1], ""), id="second-missing"),
        pytest.param(GOOD + "- " + DIRECTIVES[0] + "\n", id="first-duplicated"),
        pytest.param(GOOD + DIRECTIVES[1] + "\n", id="second-duplicated"),
        pytest.param(GOOD.replace("fix the layout.", "fix the layout"), id="punctuation-drift"),
        pytest.param(GOOD.replace("(AX)", "(AI)"), id="wording-drift"),
        pytest.param(GOOD.replace("Cut taglines", "cut taglines"), id="case-drift"),
        pytest.param(GOOD.replace("helper text and", "helper text, and"), id="comma-drift"),
        pytest.param(GOOD.replace("\n", "\r\n"), id="crlf"),
    ],
)
def test_policy_checker_rejects_drift(mutated: str) -> None:
    assert policy_problems(mutated), "checker must flag a missing, duplicated or reworded directive"


def test_policy_checker_accepts_canonical_text() -> None:
    assert policy_problems(GOOD) == []
