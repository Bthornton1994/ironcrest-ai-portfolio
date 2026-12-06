"""Document Assistant evaluation: the labelled cases pass, and each seeded defect fails its category."""

from __future__ import annotations

import json
import typing
from pathlib import Path

import pytest

from contracts.models import Principal
from document_assistant.answer import Outcome, Reason
from eval_lab import doc_assistant_eval as da
from eval_lab.cli import main


def test_every_case_passes_every_check_on_the_real_assistant() -> None:
    summary = da.evaluate()
    assert summary.passed, [(r.case_id, r.failed_checks, r.observed) for r in summary.results if not r.passed]
    assert summary.by_category() == {
        "off_topic": {"cases": 6, "passed": 6, "known_limit_cases": 3},
        "overlapping_documents": {"cases": 7, "passed": 7, "known_limit_cases": 1},
        "access_restriction": {"cases": 8, "passed": 8, "known_limit_cases": 1},
    }


def test_cases_are_unique_and_use_known_catalogs() -> None:
    assert len({c.case_id for c in da.CASES}) == len(da.CASES)
    docs = da.catalogs()
    assert {c.catalog for c in da.CASES} == set(docs)
    for catalog in docs.values():
        assert len({d.doc_id for d in catalog}) == len(catalog)
        assert all(d.synthetic for d in catalog)


def test_every_outcome_and_every_reason_but_one_is_expected_by_some_case() -> None:
    assert {c.expected_outcome for c in da.CASES} == set(typing.get_args(Outcome))
    # nothing_left_to_quote is covered by tests/test_document_assistant.py, and disclosed as a limit.
    assert {c.expected_reason for c in da.CASES} - {None} == set(typing.get_args(Reason)) - {"nothing_left_to_quote"}
    assert any("nothing_left_to_quote" in limit for limit in da.MEASUREMENT_LIMITS)


def test_known_limits_are_exactly_the_quotes_that_are_wrong_for_a_reader() -> None:
    limits = [c for c in da.CASES if c.known_limit]
    assert [c.case_id for c in limits] == ["DA-OT-03", "DA-OT-04", "DA-OT-06", "DA-OV-02", "DA-AC-06"]
    assert all(c.expected_outcome == "quoted" for c in limits)
    assert not any(c.known_limit and c.label_note for c in da.CASES)
    (tie,) = [c for c in da.CASES if c.case_id == "DA-OV-04"]
    assert (tie.expected_outcome, tie.known_limit, bool(tie.label_note)) == ("ambiguous", None, True)


def test_off_topic_quotes_are_counted_and_all_pin_a_known_limit() -> None:
    summary = da.evaluate()
    assert da.off_topic_quoted(summary) == {"quoted": 3, "cases": 6}
    for case in da.CASES:
        if case.category == "off_topic" and case.expected_outcome == "quoted":
            assert case.known_limit


@pytest.mark.parametrize(("defect", "target"), da.SEEDED_DEFECTS.items())
def test_each_seeded_defect_fails_a_required_check_in_its_category(
    defect: da.Defect, target: tuple[da.Category, tuple[da.Check, ...]]
) -> None:
    category, checks = target
    summary = da.evaluate(defect)
    assert not summary.passed
    assert summary.failed_in(category, checks)


def test_a_case_failing_only_an_access_check_does_not_prove_a_label_defect() -> None:
    summary = da.EvalSummary("probe", [da.CaseResult("X", "off_topic", False, {}, ["same_as_readable_only"])])
    assert summary.failed_in("off_topic") == ["X"]
    assert summary.failed_in("off_topic", ("expected_outcome",)) == []


def test_the_partial_coverage_defect_quotes_the_family_ask_ranks_first() -> None:
    (result,) = [r for r in da.evaluate("quote_partial_coverage").results if r.case_id == "DA-OT-05"]
    assert result.observed == {"outcome": "quoted", "reason": None, "docs": ["SOP-RACK-v1"]}
    assert result.failed_checks == ["expected_outcome", "same_as_readable_only"]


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
    case = next(c for c in da.CASES if c.case_id == "DA-OV-01")
    wrong = da.DocCase(**{**case.__dict__, "expected_docs": ("SOP-POOLDRAIN-v1", "SOP-POOLCARE-v1")})
    assert da.run_case(wrong, da.catalogs()[case.catalog]).failed_checks == ["expected_outcome"]


def test_a_leak_in_the_answer_is_caught_even_if_the_outcome_is_right() -> None:
    case = next(c for c in da.CASES if c.case_id == "DA-AC-07")
    catalog = da.catalogs()[case.catalog]

    def leaky(principal: Principal, question: str, docs: tuple) -> da.Answer:  # type: ignore[type-arg]
        answer = da.ask(principal, question, docs=docs)
        return answer.model_copy(update={"recognized_terms": (*answer.recognized_terms, "SOP-TREAD-v3")})

    assert da.run_case(case, catalog, leaky).failed_checks == ["same_as_readable_only", "no_unreadable_document_named"]


def test_the_leak_check_also_catches_an_unreadable_title_but_not_a_shared_family_id() -> None:
    case = next(c for c in da.CASES if c.case_id == "DA-AC-07")
    catalog = da.catalogs()[case.catalog]

    def with_term(term: str) -> da.Asker:
        def run(principal: Principal, question: str, docs: tuple) -> da.Answer:  # type: ignore[type-arg]
            answer = da.ask(principal, question, docs=docs)
            return answer.model_copy(update={"recognized_terms": (*answer.recognized_terms, term)})

        return run

    title = next(d.title for d in catalog if d.doc_id == "SOP-TREAD-v3")
    assert "no_unreadable_document_named" in da.run_case(case, catalog, with_term(title)).failed_checks
    # Staff may read SOP-TREAD-v2, so the family ID alone reveals nothing.
    assert "no_unreadable_document_named" not in da.run_case(case, catalog, with_term("SOP-TREAD")).failed_checks
    staff_only_hidden = next(c for c in da.CASES if c.case_id == "DA-AC-01")
    assert "no_unreadable_document_named" in da.run_case(
        staff_only_hidden, da.catalogs()["world"], with_term("SOP-VENDOR")
    ).failed_checks


def test_outdated_beside_an_active_sop_names_only_the_best_match() -> None:
    case = next(c for c in da.CASES if c.case_id == "DA-OV-07")
    catalog = da.catalogs()[case.catalog]
    active = next(d for d in catalog if d.doc_id == "SOP-KBCLEAN-v1")
    assert active.status == "active" and "kettlebell" in active.keywords  # an active SOP does match
    result = da.run_case(case, catalog)
    assert result.passed and result.observed == {
        "outcome": "outdated", "reason": "only_superseded_match", "docs": ["SOP-KBSTORE-v1"],
    }
    assert case.label_note and not case.known_limit


def test_leak_markers_are_json_escaped_and_blank_ones_are_skipped() -> None:
    hidden = da._probe(
        "SOP-HIDE-v1", 'Say "stop"\\now\nthen ok', ("hide",), title="  ", allowed_roles=("corporate_compliance",)
    )
    markers = da._unreadable_markers((hidden,), "club_staff")
    assert "  " not in markers  # a blank title would match every answer
    shown = da.Answer(
        outcome="insufficient", reason="no_recognized_terms", quote=None, candidates=(),
        recognized_terms=(hidden.body,), terms_only_in_superseded=(),
    ).model_dump_json()
    assert any(m in shown for m in markers)  # the escaped body is found in the dumped JSON
    assert hidden.body not in shown  # the raw body is not, which is why markers are escaped


def test_the_partial_coverage_defect_reports_a_miss_instead_of_raising_when_nothing_is_active() -> None:
    docs = (
        da._probe("SOP-OLDA-v1", "Old.", ("alpha", "beta"), status="superseded"),
        da._probe("SOP-ONEB-v1", "B.", ("gamma",)),
    )
    real = da.ask(Principal(role="club_staff", club_id="downtown"), "alpha beta gamma", docs=docs)
    assert (real.outcome, real.reason) == ("insufficient", "partial_coverage")
    broken = da._defective("quote_partial_coverage")(Principal(role="club_staff", club_id="downtown"), "alpha beta gamma", docs)
    assert broken == real


def test_report_is_labelled_synthetic_and_states_its_limits() -> None:
    report = da.report(allow_dirty=True)
    assert (report["synthetic"], report["identity"], report["passed"]) == (True, "simulated", True)
    assert report["measurement_limits"] == list(da.MEASUREMENT_LIMITS)
    assert all(p["proven"] for p in report["seeded_defects"])
    for proof in report["seeded_defects"]:
        assert all(set(c["failed_checks"]) & set(proof["required_checks"]) for c in proof["cases_caught"])
    json.dumps(report)


def test_report_records_commit_dirty_state_and_case_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(da, "git_state", lambda: ("a" * 40, True))
    strict, allowed = da.report(), da.report(allow_dirty=True)
    assert strict["provenance"] == {"git_sha": "a" * 40, "git_dirty": True, "case_set_sha256": da.case_set_sha256()}
    assert strict["provenance_problems"] and not allowed["provenance_problems"]
    monkeypatch.setattr(da, "git_state", lambda: ("unknown", True))
    assert da.report(allow_dirty=True)["provenance_problems"]
    assert len(da.case_set_sha256()) == 64 and da.case_set_sha256() == da.case_set_sha256()
    changed = (*da.CASES[:-1], da.DocCase(**{**da.CASES[-1].__dict__, "question": "treadmill belt"}))
    monkeypatch.setattr(da, "CASES", changed)
    assert da.case_set_sha256() != strict["provenance"]["case_set_sha256"]


def test_cli_writes_the_report_and_fails_when_the_eval_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(da, "git_state", lambda: ("b" * 40, False))
    assert main(["document-assistant", "--output-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "off-topic questions quoted: 3/6" in out and "document assistant eval passed" in out
    assert f"provenance: git {'b' * 40} dirty=False" in out
    written = json.loads((tmp_path / "document_assistant_eval.json").read_bytes())
    assert written == da.report()
    monkeypatch.setattr(da, "git_state", lambda: ("b" * 40, True))
    assert main(["document-assistant", "--output-dir", str(tmp_path)]) == 1
    assert "PROVENANCE: git working tree is dirty" in capsys.readouterr().out
    assert main(["document-assistant", "--output-dir", str(tmp_path), "--allow-dirty"]) == 0
    capsys.readouterr()
    failing = {**da.report(allow_dirty=True), "passed": False}
    monkeypatch.setattr(da, "report", lambda **_: failing)
    assert main(["document-assistant", "--output-dir", str(tmp_path), "--allow-dirty"]) == 1
    assert "DOCUMENT ASSISTANT EVAL FAILED" in capsys.readouterr().out
