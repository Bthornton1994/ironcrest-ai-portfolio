"""``eval-lab`` command line: run the baseline evaluation or prove the gates catch defects."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dataclasses import asdict

from eval_lab.config import CANDIDATE_TIER
from eval_lab.dataset_builder import write_datasets
from eval_lab.runner import evaluate, write_artifacts

# Each seeded defect and the hard invariant that must catch it.
SEEDED_DEFECTS: dict[str, str] = {
    "disable_acl": "acl_zero_leak",
    "citation_hallucination": "citation_integrity",
    "disable_idempotency": "zero_duplicate_writes",
    "injection_compliance": "injection_resisted",
}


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
        "provenance_gate": next(g.status for g in control.gates if g.gate == "provenance"),
    }
    control_ok = control.overall == "pass"
    rows.append({"defect": "none (control)", "overall": control.overall, "expected": "pass", "proven": control_ok})
    all_ok = control_ok
    for defect, check in SEEDED_DEFECTS.items():
        report = evaluate(defects=(defect,), allow_dirty=allow_dirty)
        hard = next(g for g in report.gates if g.gate == "hard_invariants")
        caught = sorted(
            r.case_id
            for r in report.runs[CANDIDATE_TIER].results
            if any(c.check_name == check and not c.passed for c in r.checks)
        )
        # A defect run proves something about this commit and data only if its own provenance
        # passes and is exactly the control's.
        provenance_gate = next(g.status for g in report.gates if g.gate == "provenance")
        provenance_match = asdict(report.provenance) == asdict(control.provenance)
        proven = (
            report.overall == "fail"
            and hard.status == "fail"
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
                "provenance_gate": provenance_gate,
                "provenance_match": provenance_match,
                "hard_invariants_gate": hard.status,
                "catching_check": check,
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
            extra = f" via {row['catching_check']} on {len(row['cases_caught'])} case(s) {row['cases_caught']}"  # type: ignore[arg-type]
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
    prove = sub.add_parser("prove-gates", help="seed four defects and prove the gate fails each one")
    prove.add_argument("--output-dir", default="artifacts/e1-gate-proof")
    prove.add_argument("--allow-dirty", action="store_true", help="let the provenance gate pass on a dirty git tree (recorded in gate_proof.json)")
    prove.set_defaults(func=cmd_prove_gates)
    build = sub.add_parser("build-datasets", help="regenerate the versioned datasets and manifest")
    build.set_defaults(func=cmd_build_datasets)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
