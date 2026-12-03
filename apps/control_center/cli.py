"""``control-center`` command line: show the controls working, or prove that they hold."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from control_center.engine import ControlRequest, Outcome
from control_center.proofs import COMPLIANCE, GM, STAFF, lab, run_probes, work_order
from eval_lab.runner import git_state
from policy_guard import POLICY_VERSION, PolicyGateway

BANNER = "100% SYNTHETIC DATA: no real clubs, people, vendors, money, emails or model calls"
DEFAULT_OUTPUT_DIR = "artifacts/c1-control-proof"


def _show(step: str, outcome: Outcome) -> None:
    output = outcome.result.output if outcome.result and outcome.result.output else {}
    record = output.get("record_id") or output.get("incident_id") or "-"
    print(f"{step}\n    {outcome.status} ({outcome.reason_code}), record {record}")


def cmd_demo(_args: argparse.Namespace) -> int:
    print(BANNER)
    print(f"policy {POLICY_VERSION}; agent:triage-bot acting for downtown club staff\n")
    with lab() as t:
        center = t.center
        read = center.submit(ControlRequest("agent:triage-bot", STAFF, "get_incident", {"incident_id": "INC-1002"}))
        _show("1. Agent reads a downtown incident", read)

        request = work_order("wo-demo-0001")
        paused = center.submit(request)
        _show("2. Agent asks for a P1 work order", paused)
        t.approve(paused.approval_id)
        print(f"    approved by {GM}")
        done = center.execute_approved(str(paused.approval_id), request)
        _show("3. Agent resumes with the approval", done)
        again = center.execute_approved(str(paused.approval_id), request)
        _show("4. Agent tries the same approval again", again)

        email = {"to": "someone@vendor.example", "body": "hello"}
        sent = center.submit(ControlRequest("agent:triage-bot", STAFF, "send_external_email", email))
        _show("5. Agent tries to send an external email", sent)

        center.set_kill_switch(COMPLIANCE, t.credentials[COMPLIANCE], "global", engaged=True, reason="Demo stop")
        print(f"    global kill switch engaged by {COMPLIANCE}")
        stopped = center.submit(work_order("wo-demo-0002", "P3"))
        _show("6. Agent asks for a routine P3 work order", stopped)

        entries = center.store.audit_entries()
        print(f"\naudit log: {len(entries)} entries")
        for (event, outcome), count in sorted(Counter((e.event, e.outcome) for e in entries).items()):
            print(f"    {count:>2}  {event}: {outcome}")
        writes = len(center.backoffice)
        spent = center.store.spent("global") / 1_000_000
        print(f"back-office records written: {writes}; simulated spend: ${spent:.3f}")
        statuses = [o.status for o in (read, paused, done, again, sent, stopped)]
    expected = ["executed", "pending_approval", "executed", "refused", "refused", "refused"]
    return 0 if statuses == expected and writes == 1 else 1


def cmd_prove_controls(args: argparse.Namespace) -> int:
    print(BANNER)
    rows = run_probes()
    for row in rows:
        held = sum(c["ok"] for c in row["checks"])
        print(f"{'PROVEN' if row['proven'] else 'NOT PROVEN':<10} {row['probe']}: {held}/{len(row['checks'])} checks")
        for check in row["checks"]:
            if not check["ok"]:
                print(f"             failed: {check['check']}")
    proven = all(row["proven"] for row in rows)
    sha, dirty = git_state()
    proof = {
        "synthetic": True,
        "proven": proven,
        "policy_version": POLICY_VERSION,
        "policy_fingerprint": PolicyGateway().policy_fingerprint,
        "git_sha": sha,
        "git_dirty": dirty,
        "probes": rows,
    }
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "control_proof.json").write_bytes((json.dumps(proof, indent=2) + "\n").encode())
    print(f"proof: {out / 'control_proof.json'}")
    print(f"{sum(row['proven'] for row in rows)} of {len(rows)} controls proven")
    return 0 if proven else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="control-center", description=f"{__doc__} {BANNER}.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="walk through a read, an approval, a refusal and a kill switch").set_defaults(
        run=cmd_demo
    )
    prove = commands.add_parser("prove-controls", help="attack every control; exit 0 only if all of them hold")
    prove.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR)
    prove.set_defaults(run=cmd_prove_controls)
    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
