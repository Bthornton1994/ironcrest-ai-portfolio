"""``eval-lab-api`` command line: serve the API on the loopback interface."""

from __future__ import annotations

import argparse
from pathlib import Path

import uvicorn

from eval_lab_api.app import DEFAULT_ARTIFACTS_DIR, create_app


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="eval-lab-api", description="Ironcrest AI Evaluation Lab API (100% synthetic data)")
    parser.add_argument("--host", default="127.0.0.1", help="interface to bind; anything but loopback exposes the API, which has no login; requests must be addressed to this name or to loopback")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--artifacts-dir", type=Path, default=DEFAULT_ARTIFACTS_DIR)
    args = parser.parse_args(argv)
    uvicorn.run(create_app(args.artifacts_dir, args.host), host=args.host, port=args.port)
