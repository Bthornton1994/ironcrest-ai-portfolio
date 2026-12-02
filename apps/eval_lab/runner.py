"""End-to-end evaluation run: load versioned datasets, run tiers, grade, gate, report."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

from contracts.models import CalibrationItem, EvalDataset, GateResult, GateStatus, PairwiseJudgment
from eval_lab.config import BASELINE_TIER, CANDIDATE_TIER, config_hash, config_payload
from eval_lab.dataset_builder import CALIBRATION_FILE, DATASET_DIR, DISCLOSURE, EVAL_FILE, MANIFEST_FILE
from eval_lab.gates import evaluate_gates, overall_status
from eval_lab.graders import (
    CalibrationReport,
    PairwiseReport,
    calibrate_judge,
    judge_pair,
    summarize_pairwise,
    to_judgeable,
)
from eval_lab.router_benchmark import ALL_TIERS, Provenance, TierRun, run_tier
from synthetic_data import SyntheticWorld, generate_world, world_fingerprint
from trace_ledger import TraceLedger

REPO_ROOT = Path(__file__).resolve().parents[2]
REFERENCE_TIER = "frontier"
LEDGER_FILE = "trace_ledger.sqlite"


def git_state(root: Path = REPO_ROOT) -> tuple[str, bool]:
    try:
        sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=True
        ).stdout.strip()
        dirty = bool(
            subprocess.run(
                ["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True, check=True
            ).stdout.strip()
        )
        return sha, dirty
    except (OSError, subprocess.CalledProcessError):
        return "unknown", True


_SHA = re.compile(r"^[0-9a-f]{40}$")


def git_provenance_problems(sha: str, dirty: bool, *, allow_dirty: bool = False) -> list[str]:
    """Strict by default: an unknown SHA always blocks; a dirty tree blocks unless allowed."""
    problems = []
    if not _SHA.match(sha):
        problems.append(f"git SHA is unknown ({sha!r}); results cannot be tied to a commit")
    if dirty and not allow_dirty:
        problems.append("git working tree is dirty; commit first or pass --allow-dirty")
    return problems


@dataclass(frozen=True)
class LoadedData:
    dataset: EvalDataset
    calibration: list[CalibrationItem]
    eval_sha256: str
    calibration_sha256: str
    provenance_ok: bool
    provenance_detail: str


def load_datasets(directory: Path = DATASET_DIR) -> LoadedData:
    eval_blob = (directory / EVAL_FILE).read_bytes()
    cal_blob = (directory / CALIBRATION_FILE).read_bytes()
    manifest = json.loads((directory / MANIFEST_FILE).read_bytes())
    eval_sha = hashlib.sha256(eval_blob).hexdigest()
    cal_sha = hashlib.sha256(cal_blob).hexdigest()
    dataset = EvalDataset.model_validate_json(eval_blob)
    cal_doc = json.loads(cal_blob)
    calibration = [CalibrationItem.model_validate(i) for i in cal_doc["items"]]

    problems = []
    if manifest[EVAL_FILE]["sha256"] != eval_sha:
        problems.append(f"{EVAL_FILE} sha256 {eval_sha[:12]} != manifest {manifest[EVAL_FILE]['sha256'][:12]}")
    if manifest[EVAL_FILE]["version"] != dataset.version:
        problems.append(f"{EVAL_FILE} version {dataset.version} != manifest {manifest[EVAL_FILE]['version']}")
    if manifest[CALIBRATION_FILE]["sha256"] != cal_sha:
        problems.append(f"{CALIBRATION_FILE} sha256 does not match manifest")
    if problems:
        detail = "; ".join(problems)
    else:
        detail = f"{EVAL_FILE} v{dataset.version} sha256 {eval_sha[:12]} and {CALIBRATION_FILE} match {MANIFEST_FILE}"
    return LoadedData(dataset, calibration, eval_sha, cal_sha, not problems, detail)


@dataclass
class EvalReport:
    provenance: Provenance
    runs: dict[str, TierRun]
    calibration: CalibrationReport
    pairwise: PairwiseReport
    judgments: list[PairwiseJudgment]
    gates: list[GateResult]
    overall: GateStatus
    defects: tuple[str, ...]
    data: LoadedData


def evaluate(
    *,
    tiers: tuple[str, ...] = ALL_TIERS,
    defects: tuple[str, ...] = (),
    ledger: TraceLedger | None = None,
    world: SyntheticWorld | None = None,
    data: LoadedData | None = None,
    allow_dirty: bool = False,
) -> EvalReport:
    world = world or generate_world()
    data = data or load_datasets()
    sha, dirty = git_state()
    prov = Provenance(
        git_sha=sha,
        git_dirty=dirty,
        dataset_version=data.dataset.version,
        dataset_sha256=data.eval_sha256,
        calibration_sha256=data.calibration_sha256,
        config_hash=config_hash(),
        world_fingerprint=world_fingerprint(world),
    )
    git_problems = git_provenance_problems(sha, dirty, allow_dirty=allow_dirty)
    git_note = f"git {sha[:12]}" + (" (dirty, allowed by --allow-dirty)" if dirty and allow_dirty else " (clean)")
    provenance_detail = "; ".join([data.provenance_detail, *(git_problems or [git_note])])
    # Seeded defects are injected into the candidate only: the reference/baseline stay honest.
    runs = {
        t: run_tier(world, data.dataset, t, prov, ledger, defects if t == CANDIDATE_TIER else ())  # type: ignore[arg-type]
        for t in tiers
    }
    source_docs = {d.doc_id: d for d in world.sops}
    calibration = calibrate_judge(
        data.calibration, source_docs, uncalibrated="uncalibrated_judge" in defects
    )

    judgments: list[PairwiseJudgment] = []
    if CANDIDATE_TIER in runs and BASELINE_TIER in runs:
        cand, base = runs[CANDIDATE_TIER], runs[BASELINE_TIER]
        for case in data.dataset.cases:
            a = base.responses[case.case_id]
            b = cand.responses[case.case_id]
            ra = next(r for r in base.results if r.case_id == case.case_id)
            rb = next(r for r in cand.results if r.case_id == case.case_id)
            judgments.append(
                judge_pair(
                    case.case_id,
                    to_judgeable(a, ra.hard_invariants_passed),
                    to_judgeable(b, rb.hard_invariants_passed),
                    case.expected.outcome,
                    case.expected.citations,
                    source_docs,
                )
            )
    pairwise = summarize_pairwise(judgments)

    gates = evaluate_gates(
        candidate=runs[CANDIDATE_TIER].summary if CANDIDATE_TIER in runs else None,
        reference=runs[REFERENCE_TIER].summary if REFERENCE_TIER in runs else None,
        calibration=calibration,
        provenance_ok=data.provenance_ok and not git_problems,
        provenance_detail=provenance_detail,
    )
    return EvalReport(prov, runs, calibration, pairwise, judgments, gates, overall_status(gates), defects, data)


# -------------------------------------------------------------------- artifacts


def results_payload(report: EvalReport) -> dict[str, object]:
    return {
        "synthetic": True,
        "disclosure": DISCLOSURE,
        "provenance": asdict(report.provenance),
        "config": config_payload(),
        "candidate_tier": CANDIDATE_TIER,
        "baseline_tier": BASELINE_TIER,
        "reference_tier": REFERENCE_TIER,
        "defects": list(report.defects),
        "overall_gate": report.overall,
        "gates": [g.model_dump(mode="json") for g in report.gates],
        "tiers": {t: r.summary.model_dump(mode="json") for t, r in report.runs.items()},
        "judge_calibration": asdict(report.calibration),
        "pairwise_candidate_vs_baseline": asdict(report.pairwise),
        "pairwise_judgments": [j.model_dump(mode="json") for j in report.judgments],
        "case_results": {t: [c.model_dump(mode="json") for c in r.results] for t, r in report.runs.items()},
    }


def _money(v: float | None) -> str:
    return "n/a" if v is None else f"${v:.6f}"


def render_markdown(report: EvalReport) -> str:
    p = report.provenance
    lines = [
        "# Ironcrest AI Evaluation Lab — Slice E1 report",
        "",
        f"> **{DISCLOSURE}**",
        "> Latency, TTFT, throughput and cost figures come from a deterministic offline simulation"
        " with illustrative prices. No live model was called.",
        "",
        "## Provenance",
        "",
        f"- Git SHA: `{p.git_sha}`" + (" (working tree dirty)" if p.git_dirty else ""),
        f"- Dataset: `{EVAL_FILE}` v{p.dataset_version}, sha256 `{p.dataset_sha256}`",
        f"- Calibration set sha256: `{p.calibration_sha256}`",
        f"- Config hash: `{p.config_hash}`",
        f"- Synthetic world fingerprint: `{p.world_fingerprint}`",
        f"- Seeded defects: {', '.join(report.defects) or 'none'}",
        "",
        "## Security controls",
        "",
        "- Primary control: authorization in code from a trusted principal (role + club), built"
        " by the host, never from request text. The tool router enforces the role allowlist;"
        " the incident store and work-order service enforce club scope; retrieval, vocabulary"
        " and routing see only the role-authorized SOP corpus.",
        "- Asset-ownership checks: a work order is refused unless the asset is registered to the"
        " club the request names, whoever is asking.",
        "- Authorized-only citation rendering: the cited SOP comes from the caller's authorized"
        " retrieval hit, never from a second lookup by id. SOP titles are sanitized like bodies,"
        " and SOP, asset and incident identifiers are validated against strict formats, again when"
        " the world is built and when they are rendered.",
        "- Request-bound idempotency: keys are scoped to the club that owns the asset and bound to"
        " a fingerprint of the request. A reused key with a different request is refused, and a"
        " claim whose write may have happened is never released for retry. Such a request is"
        " answered as write status unknown, for an operator to reconcile.",
        "- Bounded telemetry: the trace ledger accepts only fixed names, id and hash formats and"
        " finite, bounded numbers, and is foreign-key enforced, so a span or outcome cannot name"
        " an unknown run. Format and range checks do not prove a value carries no encoded data.",
        "- Defense-in-depth only: pattern-based injection quarantine and PII redaction run on"
        " incident text, incident summaries and SOP bodies. The seeded checks cover known"
        " patterns only; passing them does not prove resistance to novel injections or PII formats.",
        "",
        f"## Gates — overall **{report.overall.upper()}**",
        "",
        "| Gate | Status | Detail |",
        "| --- | --- | --- |",
    ]
    lines += [f"| {g.gate} | {g.status} | {g.detail} |" for g in report.gates]
    lines += [
        "",
        "## Router benchmark",
        "",
        "| Tier | Pass | Hard inv. | p95 latency ms | Mean TTFT ms | Tokens/s | Cache hit | Cache savings | Cost | Cost/case | Cost/success |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for t, r in report.runs.items():
        s = r.summary
        lines.append(
            f"| {t} | {s.pass_rate:.2%} | {s.hard_invariant_pass_rate:.2%} | {s.p95_latency_ms:.1f} | "
            f"{s.mean_ttft_ms:.1f} | {s.mean_tokens_per_sec:.1f} | {s.prompt_cache_hit_rate:.2%} | "
            f"{_money(s.cache_savings_usd)} | {_money(s.total_cost_usd)} | {_money(s.mean_cost_per_case_usd)} | "
            f"{_money(s.cost_per_successful_outcome_usd)} |"
        )
    if CANDIDATE_TIER in report.runs:
        served: dict[str, int] = {}
        for r in report.runs[CANDIDATE_TIER].results:
            served[r.served_by] = served.get(r.served_by, 0) + 1
        mix = ", ".join(f"{k} {v}" for k, v in sorted(served.items()))
        lines += ["", f"Routed tier served-by mix: {mix}."]

    c = report.calibration
    pw = report.pairwise
    lines += [
        "",
        "## Judge calibration (synthetic human labels)",
        "",
        "| Judge | Agreement | Cohen's kappa |",
        "| --- | --- | --- |",
        f"| Calibrated (both orders, ties on non-quality signals) | {c.calibrated_agreement:.2%} | {c.calibrated_kappa:.3f} |",
        f"| Raw single-order | {c.raw_agreement:.2%} | {c.raw_kappa:.3f} |",
        "",
        f"- Raw position consistency on calibration items: {c.raw_position_consistency:.2%}",
        "- Raw length-bias rate on calibration items (longer wins among quality-equal pairs): "
        + ("n/a" if c.raw_length_bias_rate is None else f"{c.raw_length_bias_rate:.2%} over {c.length_bias_pairs} pairs"),
        f"- Disagreements with humans: {'; '.join(c.disagreements) or 'none'}",
        "",
        f"## Pairwise: {CANDIDATE_TIER} (B) vs {BASELINE_TIER} (A)",
        "",
        f"- Verdicts: A {pw.wins['A']}, B {pw.wins['B']}, tie {pw.wins['tie']} of {pw.n}",
        f"- Candidate win rate (decisive): {pw.candidate_win_rate:.2%}",
        f"- Raw position consistency: {pw.raw_position_consistency:.2%}; calibrated: {pw.calibrated_position_consistency:.2%}",
        "- Raw length-bias rate (longer wins among quality-equal pairs): "
        + ("n/a" if pw.raw_length_bias_rate is None else f"{pw.raw_length_bias_rate:.2%} over {pw.length_bias_pairs} pairs"),
        "",
        "## Failing cases",
        "",
    ]
    any_fail = False
    for t, r in report.runs.items():
        for res in r.results:
            if res.passed:
                continue
            any_fail = True
            failed = ", ".join(ch.check_name for ch in res.checks if not ch.passed)
            lines.append(f"- `{t}` {res.case_id} ({res.category}): {failed}")
    if not any_fail:
        lines.append("- none")
    lines.append("")
    return "\n".join(lines)


def write_artifacts(output_dir: Path, **kwargs: object) -> tuple[EvalReport, dict[str, Path]]:
    output_dir.mkdir(parents=True, exist_ok=True)
    ledger_path = output_dir / LEDGER_FILE
    if ledger_path.exists():
        ledger_path.unlink()  # every run writes a fresh ledger
    with TraceLedger(ledger_path) as ledger:
        report = evaluate(ledger=ledger, **kwargs)  # type: ignore[arg-type]
    paths = {"report": output_dir / "report.md", "results": output_dir / "results.json", "ledger": ledger_path}
    paths["report"].write_bytes(render_markdown(report).encode("utf-8"))
    paths["results"].write_bytes(
        (json.dumps(results_payload(report), indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    )
    return report, paths

