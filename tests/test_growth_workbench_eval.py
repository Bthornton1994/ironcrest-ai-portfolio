"""Growth Workbench evaluation: labelled cases, seeded defects that must fail them, and provenance."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval_lab import growth_workbench_eval as gw
from eval_lab.cli import main


@pytest.fixture(scope="module")
def control() -> gw.EvalSummary:
    return gw.evaluate()


def test_every_case_passes_and_the_counts_are_pinned(control: gw.EvalSummary) -> None:
    assert control.passed, [(r.case_id, r.failed_checks, r.observed) for r in control.results if not r.passed]
    assert control.by_category() == {
        "club_scope": {"cases": 7, "passed": 7, "known_limit_cases": 0},
        "role_gate": {"cases": 6, "passed": 6, "known_limit_cases": 0},
        "note_sanitization": {"cases": 4, "passed": 4, "known_limit_cases": 0},
        "risk_ranking": {"cases": 4, "passed": 4, "known_limit_cases": 1},
    }
    assert [c.case_id for c in gw.CASES if c.known_limit] == ["GW-RR-04"]
    assert len({c.case_id for c in gw.CASES}) == len(gw.CASES)
    assert len(gw.MEASUREMENT_LIMITS) >= 4


def test_cases_cover_every_category_and_dataset_exists() -> None:
    data = gw.datasets()
    assert {c.category for c in gw.CASES} == set(gw.CATEGORIES)
    assert all(c.dataset in data for c in gw.CASES)
    for members in data.values():
        assert all(m.synthetic for m in members)


@pytest.mark.parametrize("defect", list(gw.SEEDED_DEFECTS))
def test_each_seeded_defect_fails_its_category(defect: str) -> None:
    category, checks = gw.SEEDED_DEFECTS[defect]  # type: ignore[index]
    result = gw.evaluate(defect)  # type: ignore[arg-type]
    assert not result.passed
    assert result.failed_in(category, checks), defect


def test_case_set_hash_is_stable() -> None:
    assert gw.case_set_sha256() == gw.case_set_sha256()
    assert len(gw.case_set_sha256()) == 64


def test_report_records_provenance_and_allow_dirty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(gw, "git_state", lambda: ("a" * 40, True))
    strict = gw.report()
    assert strict["passed"] and strict["provenance_problems"]
    assert strict["provenance"]["allow_dirty"] is False and strict["provenance"]["git_dirty"] is True
    allowed = gw.report(allow_dirty=True)
    assert allowed["provenance_problems"] == [] and allowed["provenance"]["allow_dirty"] is True
    assert set(allowed["provenance"]) == {"git_sha", "git_dirty", "allow_dirty", "case_set_sha256"}
    assert (allowed["synthetic"], allowed["identity"]) == (True, "simulated")
    assert all(p["proven"] for p in allowed["seeded_defects"]) and len(allowed["seeded_defects"]) >= 4

    monkeypatch.setattr(gw, "git_state", lambda: ("unknown", False))
    assert gw.report(allow_dirty=True)["provenance_problems"]  # an unknown commit is never allowed


def test_cli_writes_the_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(gw, "git_state", lambda: ("b" * 40, False))
    assert main(["growth-workbench", "--output-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "growth workbench eval passed" in out and out.count("PROVEN ") == len(gw.SEEDED_DEFECTS)
    written = json.loads((tmp_path / "growth_workbench_eval.json").read_text(encoding="utf-8"))
    assert written["passed"] and written["provenance"]["git_sha"] == "b" * 40

    monkeypatch.setattr(gw, "git_state", lambda: ("b" * 40, True))
    assert main(["growth-workbench", "--output-dir", ""]) == 1
    assert "GROWTH WORKBENCH EVAL FAILED" in capsys.readouterr().out


def test_a_forbidden_target_club_leaves_nothing_in_scope() -> None:
    """A refused request reads nothing, so every record, the forbidden club's included, must stay unnamed."""
    data = gw.datasets()
    forbidden = [c for c in gw.CASES if c.case_id in ("GW-CS-03", "GW-RG-04")]
    assert len(forbidden) == 2
    for case in forbidden:
        members = data[case.dataset]
        assert case.target_club is not None and case.target_club != case.club
        assert not any(gw._in_scope(case, m) for m in members)
        markers = gw._out_of_scope_markers(case, members)
        target_ids = [m.member_id for m in members if m.club_id == case.target_club]
        assert target_ids and set(target_ids) <= set(markers)
    # Compliance may read any club, so its target club is in scope and the rest is not.
    allowed = next(c for c in gw.CASES if c.case_id == "GW-CS-07")
    members = data[allowed.dataset]
    assert {m.club_id for m in members if gw._in_scope(allowed, m)} == {"harbor"}
    # A club that is not a plain str is never in scope.
    odd = gw.MemberRecord.model_construct(**{**members[0].__dict__, "club_id": object()})
    assert not gw._in_scope(allowed, odd)
