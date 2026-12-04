"""``control-center-api`` command line: serve the API on the loopback interface."""

from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

import uvicorn
from pydantic import SecretStr

from control_center.engine import ControlCenter
from control_center.identity import DEFAULT_OPERATORS
from control_center_api.app import create_app
from control_center_api.demo import seed_demo
from eval_lab.runner import REPO_ROOT

DEFAULT_STATE_DIR = REPO_ROOT / "artifacts" / "c2-control-state"
DEFAULT_PROOF_PATH = REPO_ROOT / "artifacts" / "c1-control-proof" / "control_proof.json"


def prepare(center: ControlCenter, demo: bool) -> None:
    """Enroll the operators of a new state directory and show their credentials, which are not stored."""
    enrolled = {row["operator_id"] for row in center.store.overview()["operators"]}
    missing = sorted({operator.operator_id for operator in DEFAULT_OPERATORS} - enrolled)
    if enrolled and missing:
        sys.exit(
            f"control-center-api: this control state has no {', '.join(missing)}, so its setup did not finish. "
            "Start again with another --state-dir."
        )
    if enrolled:
        print(
            "Using the existing control state. Its credentials were shown only when it was created; "
            "for new ones, use another --state-dir.",
            file=sys.stderr,
        )
        return
    center.enroll_operators(show=_show)
    if demo:
        seed_demo(center)


def _show(issued: dict[str, SecretStr]) -> None:
    lines = [f"  {operator_id}  {credential.get_secret_value()}" for operator_id, credential in issued.items()]
    heading = "New control state. Synthetic operator credentials, shown only now:"
    print(heading, *lines, sep="\n", file=sys.stderr, flush=True)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="control-center-api", description="Ironcrest Agent Control Center API (100% synthetic data)"
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="interface to bind; anything but loopback exposes the API, where reads and agent requests need no "
        "credential; requests must be addressed to this name or to loopback",
    )
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR, help="created if it does not exist")
    parser.add_argument("--proof-path", type=Path, default=DEFAULT_PROOF_PATH)
    parser.add_argument(
        "--seed-demo",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="add synthetic demo records to a new state directory",
    )
    args = parser.parse_args(argv)
    try:
        center = ControlCenter(args.state_dir)
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(1, f"control-center-api: cannot open {args.state_dir}: {exc}\n")
    try:
        prepare(center, args.seed_demo)
        app = create_app(center, args.proof_path, args.host)
        # The access log would keep whole URLs, with any credential put in one by mistake.
        uvicorn.run(app, host=args.host, port=args.port, access_log=False)
    finally:
        center.close()
