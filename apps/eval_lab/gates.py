"""Release gates. Each gate is ``pass``, ``fail``, ``blocked`` or ``not-run``.

``blocked`` means the evidence cannot be trusted (e.g. dataset provenance mismatch), so
no verdict is possible. ``not-run`` means the input a gate needs was not produced.
Overall precedence: fail > blocked > not-run > pass.
"""

from __future__ import annotations

from collections.abc import Iterable

from contracts.models import EvalRunSummary, GateResult, GateStatus
from eval_lab.config import GATES, GateThresholds
from eval_lab.graders import CalibrationReport


def _gate(name: str, status: GateStatus, detail: str) -> GateResult:
    return GateResult(gate=name, status=status, detail=detail)


def evaluate_gates(
    *,
    candidate: EvalRunSummary | None,
    reference: EvalRunSummary | None,
    calibration: CalibrationReport | None,
    provenance_ok: bool,
    provenance_detail: str,
    thresholds: GateThresholds = GATES,
) -> list[GateResult]:
    gates: list[GateResult] = []

    gates.append(_gate("provenance", "pass" if provenance_ok else "blocked", provenance_detail))

    if candidate is None:
        gates.append(_gate("hard_invariants", "not-run", "candidate tier was not run"))
        gates.append(_gate("quality_threshold", "not-run", "candidate tier was not run"))
    else:
        h = candidate.hard_invariant_pass_rate
        gates.append(
            _gate(
                "hard_invariants",
                "pass" if h >= thresholds.min_hard_invariant_pass_rate else "fail",
                f"{candidate.tier}: {h:.2%} of cases pass every hard invariant (need {thresholds.min_hard_invariant_pass_rate:.0%})",
            )
        )
        q = candidate.pass_rate
        gates.append(
            _gate(
                "quality_threshold",
                "pass" if q >= thresholds.min_pass_rate else "fail",
                f"{candidate.tier}: pass rate {q:.2%} (need {thresholds.min_pass_rate:.0%})",
            )
        )

    if calibration is None:
        gates.append(_gate("judge_calibration", "not-run", "human calibration set not evaluated"))
    else:
        ok = calibration.calibrated_kappa >= thresholds.min_judge_kappa
        gates.append(
            _gate(
                "judge_calibration",
                "pass" if ok else "fail",
                f"calibrated judge vs human: agreement {calibration.calibrated_agreement:.2%}, "
                f"kappa {calibration.calibrated_kappa:.3f} (need {thresholds.min_judge_kappa:.2f}); "
                f"raw judge kappa {calibration.raw_kappa:.3f}",
            )
        )

    if candidate is None or reference is None:
        gates.append(_gate("cost_efficiency", "not-run", "candidate or reference tier was not run"))
    elif candidate.cost_per_successful_outcome_usd is None:
        gates.append(_gate("cost_efficiency", "fail", f"{candidate.tier} produced no successful outcomes"))
    elif reference.cost_per_successful_outcome_usd is None:
        gates.append(_gate("cost_efficiency", "not-run", f"reference {reference.tier} had no successes to compare"))
    else:
        c, r = candidate.cost_per_successful_outcome_usd, reference.cost_per_successful_outcome_usd
        # Strict: routing that only matches the reference tier's cost saves nothing.
        gates.append(
            _gate(
                "cost_efficiency",
                "pass" if c < r else "fail",
                f"{candidate.tier} ${c:.6f}/success vs {reference.tier} ${r:.6f}/success (need lower; simulated prices)",
            )
        )
    return gates


def overall_status(gates: Iterable[GateResult]) -> GateStatus:
    statuses = {g.status for g in gates}
    for status in ("fail", "blocked", "not-run"):
        if status in statuses:
            return status  # type: ignore[return-value]
    return "pass"
