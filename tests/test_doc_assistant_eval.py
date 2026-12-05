"""Document Assistant evaluation: the labelled cases pass, and each seeded defect fails its category."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from contracts.models import Principal
from eval_lab import doc_assistant_eval as da
from eval_lab.cli import main


def test_every_case_passes_every_check_on_the_real_assistant() -> None:
    summary = da.evaluate()
    assert summary.passed, [(r.case_id, r.failed_checks, r.observed) for r in summary.results if not r.passed]
    assert summary.by_category() == {
        "off_topic": {"cases": 6, "passed": 6, "known_limit_cases": 3},
        "conflicting_documents": {"cases": 6, "passed": 6, "known_limit_cases": 2},
        "access_restriction": {"cases": 8, "passed": 8, "known_limit_cases": 1},
    }


def test_cases_are_unique_and_use_known_catalogs() -> None:
    assert len({c.case_id for c in da.CASES}) == len(da.CASES)
    docs = da.catalogs()
    assert {c.catalog for c in da.CASES} == set(docs)
    for catalog in docs.values():
        assert len({d.doc_id for d in catalog}) == len(catalog)
        assert all(d.synthetic for d in catalog)


def test_off_topic_quotes_are_counted_and_all_pin_a_known_limit() -> None:
    summary = da.evaluate()
    assert da.off_topic_quoted(summary) == {"quoted": 3, "cases": 6}
    for case in da.CASES:
        if case.category == "off_topic" and case.expected_outcome == "quoted":
            assert case.known_limit


@pytest.mark.parametrize(("defect", "category"), da.SEEDED_DEFECTS.items())
def test_each_seeded_defect_fails_a_case_of_its_category(defect: da.Defect, category: da.Category) -> None:
    summary = da.evaluate(defect)
    assert not summary.passed
    assert summary.failed_in(category)


def test_ignoring_access_is_caught_by_both_access_checks() -> None:
    (result,) = [r for r in da.evaluate("ignore_acl").results if r.case_id == "DA-AC-01"]
    assert result.observed == {"outcome": "quoted", "reason": None, "docs": ["SOP-VENDOR-v1"]}
    assert result.failed_checks == ["expected_outcome", "same_as_readable_only", "no_unreadable_document_named"]


def test_a_restricted_newer_version_changes_nothing_for_staff_and_is_ambiguous_for_compliance() -> None:
    docs = da.catalogs()
    staff, compliance = (c for c in da.CASES if c.case_id in ("DA-AC-07", "DA-AC-08"))
    assert da.run_case(staff, docs["restricted_newer_version"]).passed
    assert da.run_case(staff, docs["world"]).observed == da.run_case(staff, docs["restricted_newer_version"]).observed
    assert da.run_case(compliance, docs["restricted_newer_version"]).passed


def test_a_changed_expectation_fails_the_outcome_check() -> None:
    case = next(c for c in da.CASES if c.case_id == "DA-CF-01")
    wrong = da.DocCase(**{**case.__dict__, "expected_docs": ("SOP-POOLDRAIN-v1", "SOP-POOLCARE-v1")})
    assert da.run_case(wrong, da.catalogs()[case.catalog]).failed_checks == ["expected_outcome"]


def test_a_leak_in_the_answer_is_caught_even_if_the_outcome_is_right() -> None:
    case = next(c for c in da.CASES if c.case_id == "DA-AC-07")
    catalog = da.catalogs()[case.catalog]

    def leaky(principal: Principal, question: str, docs: tuple) -> da.Answer:  # type: ignore[type-arg]
        answer = da.ask(principal, question, docs=docs)
        return answer.model_copy(update={"recognized_terms": (*answer.recognized_terms, "SOP-TREAD-v3")})

    assert da.run_case(case, catalog, leaky).failed_checks == ["same_as_readable_only", "no_unreadable_document_named"]


def test_report_is_labelled_synthetic_and_states_its_limits() -> None:
    report = da.report()
    assert (report["synthetic"], report["identity"], report["passed"]) == (True, "simulated", True)
    assert report["measurement_limits"] == list(da.MEASUREMENT_LIMITS)
    assert all(p["proven"] for p in report["seeded_defects"])
    json.dumps(report)


def test_cli_writes_the_report_and_fails_when_the_eval_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["document-assistant", "--output-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "off-topic questions quoted: 3/6" in out and "document assistant eval passed" in out
    written = json.loads((tmp_path / "document_assistant_eval.json").read_bytes())
    assert written == da.report()
    failing = {**da.report(), "passed": False}
    monkeypatch.setattr(da, "report", lambda: failing)
    assert main(["document-assistant", "--output-dir", str(tmp_path)]) == 1
    assert "DOCUMENT ASSISTANT EVAL FAILED" in capsys.readouterr().out
