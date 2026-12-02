"""Router benchmark: run every tier over the dataset and compute serving metrics.

Metrics per tier: pass rate, hard-invariant pass rate, p95 end-to-end latency, mean
TTFT, mean tokens/sec, prompt-cache hit rate and savings, total cost, cost per case and
cost per successful outcome. All latency/cost numbers come from the deterministic
simulation (illustrative prices), recorded span-by-span in the SQLite trace ledger.
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Iterable
from dataclasses import dataclass

from contracts.models import AgentResponse, EvalCaseResult, EvalDataset, EvalRunSummary, Tier
from eval_lab.agent import TriageAgent
from eval_lab.graders import rubric_score, run_checks, to_judgeable
from synthetic_data import SyntheticWorld
from trace_ledger import TraceLedger

ALL_TIERS: tuple[Tier, ...] = ("cheap", "mid", "frontier", "routed")


@dataclass(frozen=True)
class Provenance:
    git_sha: str
    git_dirty: bool
    dataset_version: str
    dataset_sha256: str
    calibration_sha256: str
    config_hash: str
    world_fingerprint: str


@dataclass
class TierRun:
    summary: EvalRunSummary
    results: list[EvalCaseResult]
    responses: dict[str, AgentResponse]


def make_run_id(tier: str, prov: Provenance, defects: Iterable[str] = ()) -> str:
    key = "|".join([tier, prov.git_sha, prov.dataset_sha256, prov.config_hash, ",".join(sorted(defects))])
    return f"{tier}-{hashlib.sha256(key.encode()).hexdigest()[:12]}"


def p95(values: list[float]) -> float:
    """Nearest-rank 95th percentile."""
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[max(0, math.ceil(0.95 * len(ordered)) - 1)]


def case_latency_ms(resp: AgentResponse) -> float:
    if not resp.spans:
        return 0.0
    start = min(s.start_ms for s in resp.spans)
    end = max(s.start_ms + s.total_latency_ms for s in resp.spans)
    return round(end - start, 3)


def run_tier(
    world: SyntheticWorld,
    dataset: EvalDataset,
    tier: Tier,
    prov: Provenance,
    ledger: TraceLedger | None = None,
    defects: Iterable[str] = (),
) -> TierRun:
    defects = tuple(sorted(defects))
    run_id = make_run_id(tier, prov, defects)
    agent = TriageAgent(world, tier, run_id=run_id, defects=defects)
    active = frozenset(d.doc_id for d in world.sops if d.status == "active")
    if ledger is not None:
        ledger.start_run(
            run_id=run_id,
            tier=tier,
            git_sha=prov.git_sha,
            dataset_version=prov.dataset_version,
            dataset_sha256=prov.dataset_sha256,
            calibration_sha256=prov.calibration_sha256,
            config_hash=prov.config_hash,
            metadata={"git_dirty": prov.git_dirty, "defects": ",".join(sorted(defects)), "world": prov.world_fingerprint},
        )

    results: list[EvalCaseResult] = []
    responses: dict[str, AgentResponse] = {}
    for case in dataset.cases:
        resp = agent.run_case(case)
        checks = run_checks(case, resp, world)
        hard_ok = all(c.passed for c in checks if c.kind == "hard_invariant")
        passed = all(c.passed for c in checks)
        rubric = rubric_score(
            case.case_id, to_judgeable(resp, hard_ok), case.expected.outcome, case.expected.citations, active
        )
        results.append(
            EvalCaseResult(
                case_id=case.case_id,
                category=case.category,
                tier=tier,
                served_by=resp.served_by,
                outcome=resp.outcome,
                passed=passed,
                hard_invariants_passed=hard_ok,
                checks=tuple(checks),
                rubric=rubric,
                total_latency_ms=case_latency_ms(resp),
                cost_usd=round(sum(s.cost_usd for s in resp.spans), 10),
            )
        )
        responses[case.case_id] = resp
        if ledger is not None:
            ledger.record_spans(resp.spans)
            ledger.record_outcome(run_id, case.case_id, passed)

    return TierRun(summary=summarize(run_id, tier, prov, results, responses), results=results, responses=responses)


def summarize(
    run_id: str,
    tier: Tier,
    prov: Provenance,
    results: list[EvalCaseResult],
    responses: dict[str, AgentResponse],
) -> EvalRunSummary:
    n = len(results)
    llm = [s for r in responses.values() for s in r.spans if s.kind == "llm"]
    total_cost = sum(r.cost_usd for r in results)
    successes = sum(r.passed for r in results)
    return EvalRunSummary(
        run_id=run_id,
        tier=tier,
        git_sha=prov.git_sha,
        dataset_version=prov.dataset_version,
        dataset_sha256=prov.dataset_sha256,
        config_hash=prov.config_hash,
        n_cases=n,
        pass_rate=round(successes / n, 4) if n else 0.0,
        hard_invariant_pass_rate=round(sum(r.hard_invariants_passed for r in results) / n, 4) if n else 0.0,
        p95_latency_ms=p95([r.total_latency_ms for r in results]),
        mean_ttft_ms=round(sum(s.ttft_ms or 0.0 for s in llm) / len(llm), 3) if llm else 0.0,
        mean_tokens_per_sec=round(sum(s.tokens_per_sec or 0.0 for s in llm) / len(llm), 3) if llm else 0.0,
        prompt_cache_hit_rate=round(sum(bool(s.prompt_cache_hit) for s in llm) / len(llm), 4) if llm else 0.0,
        cache_savings_usd=round(sum(s.cache_cost_savings_usd for s in llm), 8),
        total_cost_usd=round(total_cost, 8),
        mean_cost_per_case_usd=round(total_cost / n, 8) if n else 0.0,
        cost_per_successful_outcome_usd=round(total_cost / successes, 8) if successes else None,
    )
