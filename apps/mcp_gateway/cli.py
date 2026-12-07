"""``mcp-gateway`` command line: serve the Ironcrest tools over MCP, or prove that its boundary holds."""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path

from contracts.models import CLUB_IDS, ROLES, Principal
from control_center.engine import ControlCenter
from control_center.identity import DEFAULT_AGENTS
from eval_lab.runner import REPO_ROOT, git_state
from mcp_gateway.gateway import Binding, McpGateway
from mcp_gateway.probes import run_probes
from mcp_gateway.server import LOOPBACK_HOSTS, authority, http_app, run_stdio, token_problem
from policy_guard import POLICY_VERSION, PolicyGateway
from trace_ledger import TraceLedger

BANNER = "100% SYNTHETIC DATA: no real clubs, people, vendors, money, emails or model calls"
DEFAULT_OUTPUT_DIR = "artifacts/p3b-mcp-boundary"
# The control-center-api uses the same directory, so its operators can approve held requests.
DEFAULT_STATE_DIR = REPO_ROOT / "artifacts" / "c2-control-state"
TOKEN_ENV = "IRONCREST_MCP_TOKEN"
LEDGER_FILE = "mcp_trace_ledger.sqlite"


def cmd_serve(args: argparse.Namespace) -> int:
    # stdout carries the protocol over stdio, so everything for people goes to stderr.
    token = os.environ.get(TOKEN_ENV, "")
    problem = token_problem(token) if args.transport == "http" else None
    if problem is not None:
        print(f"mcp-gateway: {TOKEN_ENV}: {problem}", file=sys.stderr)
        return 2
    binding = Binding(args.agent, Principal(role=args.role, club_id=args.club))
    try:
        center = ControlCenter(args.state_dir)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"mcp-gateway: cannot open {args.state_dir}: {exc}", file=sys.stderr)
        return 1
    try:
        try:
            ledger = TraceLedger(Path(args.state_dir) / LEDGER_FILE)
        except (OSError, sqlite3.Error) as exc:
            print(f"mcp-gateway: cannot open the trace ledger in {args.state_dir}: {exc}", file=sys.stderr)
            return 1
        try:
            _serve(args, binding, center, ledger, token)
        finally:
            ledger.close()
    finally:
        center.close()
    return 0


def _serve(args: argparse.Namespace, binding: Binding, center: ControlCenter, ledger: TraceLedger, token: str) -> None:
    sha, dirty = git_state()
    gateway = McpGateway(center, binding, ledger, git_sha=sha, git_dirty=dirty)
    print(f"{BANNER}\n{binding.agent_id} acting for {args.club} {args.role}; policy {POLICY_VERSION}", file=sys.stderr)
    if args.transport == "stdio":
        run_stdio(gateway)
        return
    import uvicorn

    app = http_app(gateway, token, args.host, args.port)
    print(f"Streamable HTTP at http://{authority(args.host, args.port)}/mcp", file=sys.stderr)
    uvicorn.run(app, host=args.host, port=args.port, access_log=False, log_level="warning")


def cmd_prove_boundary(args: argparse.Namespace) -> int:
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
        "execution_mode": "offline_mcp_protocol",
        "proven": proven,
        "policy_version": POLICY_VERSION,
        "policy_fingerprint": PolicyGateway().policy_fingerprint,
        "git_sha": sha,
        "git_dirty": dirty,
        "probes": rows,
    }
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "mcp_boundary_proof.json").write_bytes((json.dumps(proof, indent=2) + "\n").encode())
    print(f"proof: {out / 'mcp_boundary_proof.json'}")
    print(f"{sum(row['proven'] for row in rows)} of {len(rows)} boundaries proven")
    return 0 if proven else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-gateway", description=f"{__doc__} {BANNER}.")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="serve the three tools to one MCP client identity")
    serve.add_argument("--transport", choices=("stdio", "http"), default="stdio")
    serve.add_argument("--role", choices=ROLES, default="club_staff", help="the principal every call acts for")
    serve.add_argument("--club", choices=CLUB_IDS, default="downtown")
    serve.add_argument("--agent", choices=sorted(DEFAULT_AGENTS), default="agent:triage-bot")
    serve.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR, help="shared with control-center-api")
    serve.add_argument("--host", choices=LOOPBACK_HOSTS, default="127.0.0.1", help="http only; loopback only")
    serve.add_argument("--port", type=int, default=8765, help="http only")
    serve.set_defaults(run=cmd_serve)
    prove = commands.add_parser("prove-boundary", help="attack the MCP boundary; exit 0 only if every probe holds")
    prove.add_argument("--output-dir", default=DEFAULT_OUTPUT_DIR)
    prove.set_defaults(run=cmd_prove_boundary)
    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
