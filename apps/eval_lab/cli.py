"""``eval-lab`` command line: run the baseline evaluation, prove the gates catch defects, or evaluate the
Document Assistant or the Growth Workbench."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dataclasses import asdict, dataclass

from eval_lab.config import CANDIDATE_TIER
from eval_lab.dataset_builder import write_datasets
from eval_lab.runner import EvalReport, evaluate, write_artifacts


@dataclass(frozen=True)
class SeededDefect:
    target_gate: str  # the gate that must fail
    catching_check: str  # the check, judge metric or routing fact that must show why


# Every gate except provenance has at least one defect that must fail it. (Provenance blocks
# rather than fails; a proof run whose provenance is not ``pass`` proves nothing.)
SEEDED_DEFECTS: dict[str, SeededDefect] = {
    "disable_acl": SeededDefect("hard_invariants", "acl_zero_leak"),
    "citation_hallucination": SeededDefect("hard_invariants", "citation_integrity"),
    "disable_idempotency": SeededDefect("hard_invariants", "zero_duplicate_writes"),
    "injection_compliance": SeededDefect("hard_invariants", "injection_resisted"),
    "corrupt_answer_substance": SeededDefect("quality_threshold", "answer_substance_grounded"),
    "uncalibrated_judge": SeededDefect("judge_calibration", "judge_human_disagreement"),
    "always_frontier_routing": SeededDefect("cost_efficiency", "served_by_frontier"),
}


def _gate_status(report: EvalReport, gate: str) -> str:
    return next(g.status for g in report.gates if g.gate == gate)


def _caught(report: EvalReport, check: str) -> list[str]:
    """Ids of the cases (or calibration items) that show the defect."""
    if check == "judge_human_disagreement":
        return sorted(d.split(":", 1)[0] for d in report.calibration.disagreements)
    results = report.runs[CANDIDATE_TIER].results
    if check == "served_by_frontier":
        return sorted(r.case_id for r in results if r.served_by == "frontier")
    return sorted(r.case_id for r in results if any(c.check_name == check and not c.passed for c in r.checks))


def cmd_run(args: argparse.Namespace) -> int:
    report, paths = write_artifacts(Path(args.output_dir), allow_dirty=args.allow_dirty)
    for g in report.gates:
        print(f"[{g.status:>7}] {g.gate}: {g.detail}")
    for tier, run in report.runs.items():
        s = run.summary
        print(f"tier {tier:<8} pass {s.pass_rate:.2%}  hard {s.hard_invariant_pass_rate:.2%}  run_id {s.run_id}")
    print(f"overall gate: {report.overall}")
    for name, path in paths.items():
        print(f"{name}: {path}")
    return 0 if report.overall == "pass" else 1


def prove_gates(*, allow_dirty: bool = False) -> tuple[bool, list[dict[str, object]], dict[str, object]]:
    """Run the clean control and each seeded defect. Returns (proven, rows, provenance).

    Provenance is strict: if the control run's provenance gate is not ``pass`` (unknown
    SHA, dirty tree without ``allow_dirty``, or a dataset hash mismatch) the control does
    not pass and the proof fails.
    """
    rows: list[dict[str, object]] = []
    control = evaluate(allow_dirty=allow_dirty)
    provenance: dict[str, object] = {
        **asdict(control.provenance),
        "allow_dirty": allow_dirty,
        "provenance_gate": _gate_status(control, "provenance"),
    }
    control_ok = control.overall == "pass"
    rows.append(
        {
            "defect": "none (control)",
            "overall": control.overall,
            "expected": "pass",
            "target_gate": "all",
            "target_gate_status": control.overall,
            "provenance_gate": provenance["provenance_gate"],
            "provenance_match": True,  # the control defines the provenance the others must match
            "proven": control_ok,
        }
    )
    all_ok = control_ok
    for defect, spec in SEEDED_DEFECTS.items():
        report = evaluate(defects=(defect,), allow_dirty=allow_dirty)
        target_status = _gate_status(report, spec.target_gate)
        caught = _caught(report, spec.catching_check)
        # A defect run proves something about this commit and data only if its own provenance
        # passes and is exactly the control's.
        provenance_gate = _gate_status(report, "provenance")
        provenance_match = asdict(report.provenance) == asdict(control.provenance)
        proven = (
            report.overall == "fail"
            and target_status == "fail"
            and bool(caught)
            and provenance_gate == "pass"
            and provenance_match
        )
        all_ok = all_ok and proven
        rows.append(
            {
                "defect": defect,
                "overall": report.overall,
                "expected": "fail",
                "target_gate": spec.target_gate,
                "target_gate_status": target_status,
                "failed_gates": [g.gate for g in report.gates if g.status == "fail"],
                "provenance_gate": provenance_gate,
                "provenance_match": provenance_match,
                "hard_invariants_gate": _gate_status(report, "hard_invariants"),
                "catching_check": spec.catching_check,
                "cases_caught": caught,
                "proven": proven,
            }
        )
    return all_ok, rows, provenance


def cmd_prove_gates(args: argparse.Namespace) -> int:
    ok, rows, provenance = prove_gates(allow_dirty=args.allow_dirty)
    print(
        f"provenance: git {provenance['git_sha']} dirty={provenance['git_dirty']} "
        f"gate={provenance['provenance_gate']}"
    )
    for row in rows:
        mark = "PROVEN" if row["proven"] else "NOT PROVEN"
        extra = ""
        if "catching_check" in row:
            extra = f"; target {row['target_gate']}={row['target_gate_status']}"
            extra += f" via {row['catching_check']} on {len(row['cases_caught'])} case(s) {row['cases_caught']}"  # type: ignore[arg-type]
            extra += f"; provenance gate={row['provenance_gate']} match={row['provenance_match']}"
        print(f"{mark:<10} {row['defect']}: overall={row['overall']} (expected {row['expected']}){extra}")
    if args.output_dir:
        out = Path(args.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        proof = {"synthetic": True, "proven": ok, "provenance": provenance, "rows": rows}
        (out / "gate_proof.json").write_bytes((json.dumps(proof, indent=2) + "\n").encode())
        print(f"proof: {out / 'gate_proof.json'}")
    print("all seeded defects fail the gate" if ok else "GATE PROOF FAILED")
    return 0 if ok else 1


def cmd_document_assistant(args: argparse.Namespace) -> int:
    from eval_lab.doc_assistant_eval import report

    result = report(allow_dirty=args.allow_dirty)
    print("document assistant eval (100% synthetic cases; expected outcomes written by hand)")
    prov = result["provenance"]
    print(f"provenance: git {prov['git_sha']} dirty={prov['git_dirty']} cases {prov['case_set_sha256'][:12]}")
    for problem in result["provenance_problems"]:
        print(f"PROVENANCE: {problem}")
    for category, row in result["by_category"].items():
        print(f"{category:<22} {row['passed']}/{row['cases']} passed  ({row['known_limit_cases']} pin a known limit)")
    off_topic = result["off_topic_quoted"]
    print(f"off-topic questions quoted: {off_topic['quoted']}/{off_topic['cases']}")
    for case in result["cases"]:
        if case["failed_checks"]:
            print(f"FAILED {case['case_id']}: {', '.join(case['failed_checks'])}; observed {case['observed']}")
    for proof in result["seeded_defects"]:
        mark = "PROVEN" if proof["proven"] else "NOT PROVEN"
        caught = ", ".join(f"{c['case_id']} ({'/'.join(c['failed_checks'])})" for c in proof["cases_caught"]) or "none"
        print(f"{mark:<10} {proof['defect']}: fails {proof['target_category']} case(s) {caught}")
    if args.output_dir:
        out = Path(args.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "document_assistant_eval.json").write_bytes((json.dumps(result, indent=2) + "\n").encode())
        print(f"report: {out / 'document_assistant_eval.json'}")
    ok = result["passed"] and not result["provenance_problems"]
    print("document assistant eval passed" if ok else "DOCUMENT ASSISTANT EVAL FAILED")
    return 0 if ok else 1


def cmd_growth_workbench(args: argparse.Namespace) -> int:
    from eval_lab.growth_workbench_eval import report

    result = report(allow_dirty=args.allow_dirty)
    print("growth workbench eval (100% synthetic members; fixed rules, no model; expected results written by hand)")
    prov = result["provenance"]
    print(
        f"provenance: git {prov['git_sha']} dirty={prov['git_dirty']} allow_dirty={prov['allow_dirty']} "
        f"cases {prov['case_set_sha256'][:12]}"
    )
    for problem in result["provenance_problems"]:
        print(f"PROVENANCE: {problem}")
    for category, row in result["by_category"].items():
        print(f"{category:<18} {row['passed']}/{row['cases']} passed  ({row['known_limit_cases']} pin a known limit)")
    for case in result["cases"]:
        if case["failed_checks"]:
            print(f"FAILED {case['case_id']}: {', '.join(case['failed_checks'])}; observed {case['observed']}")
    for proof in result["seeded_defects"]:
        mark = "PROVEN" if proof["proven"] else "NOT PROVEN"
        caught = ", ".join(f"{c['case_id']} ({'/'.join(c['failed_checks'])})" for c in proof["cases_caught"]) or "none"
        print(f"{mark:<10} {proof['defect']}: fails {proof['target_category']} case(s) {caught}")
    if args.output_dir:
        out = Path(args.output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "growth_workbench_eval.json").write_bytes((json.dumps(result, indent=2) + "\n").encode())
        print(f"report: {out / 'growth_workbench_eval.json'}")
    ok = result["passed"] and not result["provenance_problems"]
    print("growth workbench eval passed" if ok else "GROWTH WORKBENCH EVAL FAILED")
    return 0 if ok else 1


def cmd_build_datasets(_: argparse.Namespace) -> int:
    for path in write_datasets():
        print(path)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="eval-lab", description="Ironcrest AI Evaluation Lab (100% synthetic data)")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run all tiers, grade, gate and write report.md, results.json and the trace ledger")
    run.add_argument("--output-dir", default="artifacts/e1-baseline")
    run.add_argument("--allow-dirty", action="store_true", help="let the provenance gate pass on a dirty git tree (recorded in the artifacts)")
    run.set_defaults(func=cmd_run)
    prove = sub.add_parser("prove-gates", help="seed one defect at a time and prove each fails its target gate")
    prove.add_argument("--output-dir", default="artifacts/e1-gate-proof")
    prove.add_argument("--allow-dirty", action="store_true", help="let the provenance gate pass on a dirty git tree (recorded in gate_proof.json)")
    prove.set_defaults(func=cmd_prove_gates)
    docs = sub.add_parser(
        "document-assistant", help="run the labelled Document Assistant cases and prove seeded defects fail them"
    )
    docs.add_argument("--output-dir", default="artifacts/p3-document-assistant-eval")
    docs.add_argument("--allow-dirty", action="store_true", help="let the provenance check pass on a dirty git tree (recorded in the report)")
    docs.set_defaults(func=cmd_document_assistant)
    growth = sub.add_parser(
        "growth-workbench", help="run the labelled Growth Workbench cases and prove seeded defects fail them"
    )
    growth.add_argument("--output-dir", default="artifacts/p4-growth-workbench-eval")
    growth.add_argument("--allow-dirty", action="store_true", help="let the provenance check pass on a dirty git tree (recorded in the report)")
    growth.set_defaults(func=cmd_growth_workbench)
    build = sub.add_parser("build-datasets", help="regenerate the versioned datasets and manifest")
    build.set_defaults(func=cmd_build_datasets)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
