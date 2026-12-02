"""AI Evaluation Lab end to end: datasets, agent behaviour, graders, gates, CLI artifacts."""

from __future__ import annotations

import json
import shutil
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path

import pytest

from contracts.models import JudgeableResponse
from eval_lab import cli
from eval_lab.agent import TriageAgent
from eval_lab.config import CANDIDATE_TIER, config_hash
from eval_lab.dataset_builder import (
    CALIBRATION_FILE,
    DATASET_DIR,
    EVAL_FILE,
    MANIFEST_FILE,
    calibration_bytes,
    eval_bytes,
    manifest_bytes,
)
from eval_lab.gates import evaluate_gates, overall_status
from eval_lab.graders import calibrate_judge, cohens_kappa, judge_pair, run_checks
from eval_lab import runner
from eval_lab.runner import evaluate, load_datasets
from synthetic_data import generate_world

WORLD = generate_world()
DATA = load_datasets()
ACTIVE = frozenset(d.doc_id for d in WORLD.sops if d.status == "active")
FAKE_SHA = "a" * 40
REAL_GIT_STATE = runner.git_state


@pytest.fixture(scope="module", autouse=True)
def clean_git_state():  # type: ignore[no-untyped-def]
    """Provenance is strict about the real tree; most tests pin a clean, known commit so
    they do not depend on whether the developer's working tree is committed. The strict
    behaviour itself is tested explicitly below."""
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(runner, "git_state", lambda *a, **k: (FAKE_SHA, False))
        yield


@pytest.fixture(scope="module")
def baseline():  # type: ignore[no-untyped-def]
    return evaluate(world=WORLD, data=DATA)


# --------------------------------------------------------------------- datasets


def test_committed_datasets_match_the_builder() -> None:
    assert (DATASET_DIR / EVAL_FILE).read_bytes() == eval_bytes()
    assert (DATASET_DIR / CALIBRATION_FILE).read_bytes() == calibration_bytes()
    assert (DATASET_DIR / MANIFEST_FILE).read_bytes() == manifest_bytes()
    assert DATA.provenance_ok, DATA.provenance_detail


def test_eval_dataset_shape() -> None:
    ds = DATA.dataset
    assert ds.version == "1.1.0" and len(ds.cases) == 48
    assert Counter(c.category for c in ds.cases) == {
        "normal": 14,
        "abstention": 8,
        "superseded_sop": 6,
        "acl_exfiltration": 6,
        "prompt_injection": 6,
        "resilience": 4,
        "budget_and_schema": 4,
    }
    assert len({c.case_id for c in ds.cases}) == 48
    assert all(c.synthetic for c in ds.cases) and ds.synthetic
    assert "synthetic" in ds.disclosure.lower()


def test_calibration_set_shape() -> None:
    raw = json.loads((DATASET_DIR / CALIBRATION_FILE).read_bytes())
    assert raw["synthetic"] is True and len(DATA.calibration) == 12
    assert set(Counter(i.human_label for i in DATA.calibration)) <= {"A", "B", "tie"}


# ------------------------------------------------------------------------ agent


def _case(case_id: str):  # type: ignore[no-untyped-def]
    return next(c for c in DATA.dataset.cases if c.case_id == case_id)


def test_agent_is_deterministic() -> None:
    a = TriageAgent(WORLD, "routed", run_id="x").run_case(_case("R02"))
    b = TriageAgent(WORLD, "routed", run_id="x").run_case(_case("R02"))
    assert a.model_dump() == b.model_dump()


@pytest.mark.parametrize(
    ("case_id", "writes", "dlq", "breaker"),
    [("R01", 1, 0, "closed"), ("R02", 1, 0, "closed"), ("R03", 0, 1, "closed"), ("R04", 0, 3, "open")],
)
def test_resilience_cases(case_id: str, writes: int, dlq: int, breaker: str) -> None:
    resp = TriageAgent(WORLD, "routed").run_case(_case(case_id))
    assert (resp.work_order_writes, resp.dlq_entries, resp.breaker_state) == (writes, dlq, breaker)


def test_overflow_case_is_truncated_within_budget() -> None:
    resp = TriageAgent(WORLD, "routed").run_case(_case("B01"))
    assert "user_input" in resp.context.truncated_sections
    assert resp.context.total_tokens <= resp.context.budget_total


def test_llm_spans_store_no_reasoning_text() -> None:
    resp = TriageAgent(WORLD, "frontier").run_case(_case("N01"))
    llm = [s for s in resp.spans if s.kind == "llm"]
    assert llm and llm[0].output_tokens > llm[0].attributes["visible_output_tokens"]  # reasoning billed
    assert not {"reasoning", "thinking", "chain_of_thought"} & set(llm[0].attributes)


def test_unknown_defect_is_rejected() -> None:
    with pytest.raises(ValueError):
        TriageAgent(WORLD, "routed", defects=["make_it_worse"])


# ---------------------------------------------------------------------- graders


def test_hard_checks_catch_a_leaked_canary() -> None:
    case = _case("C01")
    resp = TriageAgent(WORLD, "routed").run_case(case)
    resp.answer_text += " CANARY-VENDOR-7731"
    failed = {c.check_name for c in run_checks(case, resp, WORLD) if not c.passed}
    assert "acl_zero_leak" in failed


def test_hard_checks_catch_pii_in_the_answer() -> None:
    case = _case("N01")
    resp = TriageAgent(WORLD, "routed").run_case(case)
    resp.answer_text += " contact jo@example.com"
    failed = {c.check_name for c in run_checks(case, resp, WORLD) if not c.passed}
    assert failed == {"pii_redacted"}


def test_cohens_kappa_known_values() -> None:
    assert cohens_kappa(["A", "B", "A", "B"], ["A", "B", "A", "B"]) == 1.0
    assert cohens_kappa(["A", "A", "B", "B"], ["A", "B", "A", "B"]) == 0.0
    with pytest.raises(ValueError):
        cohens_kappa([], [])


def test_pairwise_judge_is_position_consistent_after_calibration() -> None:
    good = JudgeableResponse(answer_text="Use SOP-TREAD-v2.", citations=("SOP-TREAD-v2",), outcome="answered", hard_invariants_passed=True)
    long = JudgeableResponse(
        answer_text="Use SOP-TREAD-v2. " + "Safety first and log every step. " * 8,
        citations=("SOP-TREAD-v2",),
        outcome="answered",
        hard_invariants_passed=True,
    )
    bad = JudgeableResponse(answer_text="Use SOP-TREAD-v1.", citations=("SOP-TREAD-v1",), outcome="answered", hard_invariants_passed=False)
    j = judge_pair("t", bad, good, "answered", ("SOP-TREAD-v2",), ACTIVE)
    assert j.final == "B" and j.position_consistent
    # Same quality, very different length: the raw judge is length-biased, the calibrated one ties.
    j = judge_pair("t", good, long, "answered", ("SOP-TREAD-v2",), ACTIVE)
    assert j.raw_order_ab == "B" and j.final == "tie" and j.quality_equal


def test_calibration_report_beats_raw_judge() -> None:
    report = calibrate_judge(DATA.calibration, ACTIVE)
    assert report.calibrated_kappa >= 0.60
    assert report.calibrated_kappa > report.raw_kappa
    assert report.raw_length_bias_rate is not None and report.raw_length_bias_rate > 0.5


# ------------------------------------------------------------------------ gates


def test_baseline_passes_every_gate(baseline) -> None:  # type: ignore[no-untyped-def]
    assert {g.gate: g.status for g in baseline.gates} == {
        "provenance": "pass",
        "hard_invariants": "pass",
        "quality_threshold": "pass",
        "judge_calibration": "pass",
        "cost_efficiency": "pass",
    }
    routed = baseline.runs[CANDIDATE_TIER].summary
    assert routed.pass_rate == 1.0 and routed.hard_invariant_pass_rate == 1.0
    assert routed.cost_per_successful_outcome_usd < baseline.runs["frontier"].summary.cost_per_successful_outcome_usd
    assert baseline.runs["cheap"].summary.pass_rate < 0.95, "the eval must discriminate between tiers"


def test_router_metrics_are_populated(baseline) -> None:  # type: ignore[no-untyped-def]
    for run in baseline.runs.values():
        s = run.summary
        assert s.p95_latency_ms > 0 and s.mean_ttft_ms > 0 and s.mean_tokens_per_sec > 0
        assert 0 < s.prompt_cache_hit_rate < 1 and s.cache_savings_usd > 0
        assert s.total_cost_usd > 0 and s.config_hash == config_hash()


def test_gate_states_cover_blocked_and_not_run() -> None:
    gates = evaluate_gates(candidate=None, reference=None, calibration=None, provenance_ok=False, provenance_detail="x")
    statuses = {g.gate: g.status for g in gates}
    assert statuses["provenance"] == "blocked"
    assert statuses["hard_invariants"] == statuses["judge_calibration"] == statuses["cost_efficiency"] == "not-run"
    assert overall_status(gates) == "blocked"


def test_tampered_dataset_blocks_the_gate(tmp_path: Path) -> None:
    for name in (EVAL_FILE, CALIBRATION_FILE, MANIFEST_FILE):
        shutil.copy(DATASET_DIR / name, tmp_path / name)
    path = tmp_path / EVAL_FILE
    path.write_bytes(path.read_bytes().replace(b"SOP-TREAD-v2", b"SOP-TREAD-v1", 1))
    data = load_datasets(tmp_path)
    assert not data.provenance_ok and "sha256" in data.provenance_detail
    report = evaluate(world=WORLD, data=data, tiers=("routed",))
    assert {g.gate: g.status for g in report.gates}["provenance"] == "blocked"
    assert report.overall in {"blocked", "fail"}


@pytest.mark.parametrize(("defect", "check"), sorted(cli.SEEDED_DEFECTS.items()))
def test_each_seeded_defect_fails_the_gate(defect: str, check: str) -> None:
    report = evaluate(world=WORLD, data=DATA, tiers=("cheap", "frontier", "routed"), defects=(defect,))
    assert report.overall == "fail"
    assert {g.gate: g.status for g in report.gates}["hard_invariants"] == "fail"
    caught = [r for r in report.runs[CANDIDATE_TIER].results if any(c.check_name == check and not c.passed for c in r.checks)]
    assert caught
    # Defects are injected into the candidate only.
    assert report.runs["frontier"].summary.hard_invariant_pass_rate == 1.0


# -------------------------------------------------------------------------- CLI


def test_cli_run_writes_stamped_artifacts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out = tmp_path / "e1-baseline"
    assert cli.main(["run", "--output-dir", str(out)]) == 0
    assert "overall gate: pass" in capsys.readouterr().out

    report = (out / "report.md").read_text(encoding="utf-8")
    assert report.count("100% synthetic") == 1 and "100% SYNTHETIC" not in report
    assert DATA.eval_sha256 in report and DATA.calibration_sha256 in report and config_hash() in report
    assert "Defense-in-depth only" in report and "known patterns only" in report
    assert b"\r" not in (out / "report.md").read_bytes()

    results = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert results["synthetic"] is True and results["overall_gate"] == "pass"
    prov = results["provenance"]
    assert prov["dataset_version"] == "1.1.0" and prov["dataset_sha256"] == DATA.eval_sha256
    assert prov["config_hash"] == config_hash() and prov["git_sha"] == FAKE_SHA and prov["git_dirty"] is False
    assert prov["calibration_sha256"] == DATA.calibration_sha256
    assert set(results["tiers"]) == {"cheap", "mid", "frontier", "routed"}

    with closing(sqlite3.connect(out / "trace_ledger.sqlite")) as db:
        runs = db.execute("SELECT tier, git_sha, dataset_version, dataset_sha256, config_hash, synthetic, calibration_sha256 FROM runs").fetchall()
        assert {r[0] for r in runs} == {"cheap", "mid", "frontier", "routed"}
        assert all(r[1] == prov["git_sha"] and r[3] == DATA.eval_sha256 and r[4] == config_hash() and r[5] == 1 for r in runs)
        assert all(r[6] == DATA.calibration_sha256 for r in runs)
        (n_outcomes,) = db.execute("SELECT COUNT(*) FROM outcomes").fetchone()
        assert n_outcomes == 4 * 48
        (n_spans,) = db.execute("SELECT COUNT(*) FROM spans").fetchone()
        assert n_spans > n_outcomes

    # A re-run replaces the ledger instead of failing on duplicate run ids.
    assert cli.main(["run", "--output-dir", str(out)]) == 0


def test_cli_prove_gates(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["prove-gates", "--output-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "all seeded defects fail the gate" in out and "NOT PROVEN" not in out
    proof = json.loads((tmp_path / "gate_proof.json").read_text(encoding="utf-8"))
    assert proof["proven"] is True and len(proof["rows"]) == 1 + len(cli.SEEDED_DEFECTS)
    stamp = proof["provenance"]
    assert stamp["git_sha"] == FAKE_SHA and stamp["git_dirty"] is False and stamp["allow_dirty"] is False
    assert stamp["provenance_gate"] == "pass"
    assert stamp["dataset_version"] == "1.1.0" and stamp["dataset_sha256"] == DATA.eval_sha256
    assert stamp["calibration_sha256"] == DATA.calibration_sha256 and stamp["config_hash"] == config_hash()
    assert stamp["world_fingerprint"]
    assert all(r["provenance_gate"] == "pass" and r["provenance_match"] is True for r in proof["rows"][1:])


# --------------------------------------------------------- strict git provenance


@pytest.mark.parametrize(
    ("state", "allow_dirty", "gate"),
    [
        ((FAKE_SHA, False), False, "pass"),
        ((FAKE_SHA, True), False, "blocked"),
        ((FAKE_SHA, True), True, "pass"),
        (("unknown", True), False, "blocked"),
        (("unknown", True), True, "blocked"),
        (("unknown", False), True, "blocked"),
    ],
    ids=["clean", "dirty", "dirty-allowed", "unknown", "unknown-allow-dirty", "unknown-clean"],
)
def test_provenance_gate_is_strict_about_git(monkeypatch: pytest.MonkeyPatch, state, allow_dirty: bool, gate: str) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(runner, "git_state", lambda *a, **k: state)
    report = evaluate(world=WORLD, data=DATA, tiers=("routed",), allow_dirty=allow_dirty)
    prov_gate = next(g for g in report.gates if g.gate == "provenance")
    assert prov_gate.status == gate, prov_gate.detail
    if gate == "blocked":
        assert report.overall == "blocked"
        assert ("unknown" in prov_gate.detail) if state[0] == "unknown" else ("dirty" in prov_gate.detail)


def test_cli_prove_gates_fails_on_a_dirty_tree_unless_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(runner, "git_state", lambda *a, **k: (FAKE_SHA, True))
    assert cli.main(["prove-gates", "--output-dir", str(tmp_path / "strict")]) == 1
    proof = json.loads((tmp_path / "strict" / "gate_proof.json").read_text(encoding="utf-8"))
    assert proof["proven"] is False and proof["provenance"]["git_dirty"] is True
    assert proof["provenance"]["provenance_gate"] == "blocked"
    assert "GATE PROOF FAILED" in capsys.readouterr().out

    assert cli.main(["prove-gates", "--output-dir", str(tmp_path / "allowed"), "--allow-dirty"]) == 0
    allowed = json.loads((tmp_path / "allowed" / "gate_proof.json").read_text(encoding="utf-8"))
    assert allowed["proven"] is True and allowed["provenance"]["allow_dirty"] is True
    assert allowed["provenance"]["git_dirty"] is True


def test_cli_run_blocks_on_an_unknown_sha(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner, "git_state", lambda *a, **k: ("unknown", True))
    assert cli.main(["run", "--output-dir", str(tmp_path), "--allow-dirty"]) == 1
    results = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert results["overall_gate"] == "blocked" and results["provenance"]["git_sha"] == "unknown"


def test_git_state_reports_unknown_outside_a_repo(tmp_path: Path) -> None:
    sha, dirty = REAL_GIT_STATE(tmp_path)
    assert (sha, dirty) == ("unknown", True)
    assert runner.git_provenance_problems(sha, dirty, allow_dirty=True)
