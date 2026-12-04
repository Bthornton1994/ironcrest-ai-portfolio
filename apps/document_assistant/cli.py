"""``document-assistant`` command line: search the synthetic SOPs as a simulated principal."""

from __future__ import annotations

import argparse
import sys

from contracts.models import CLUB_IDS, ROLES, Principal
from document_assistant.search import Passage, SearchRefused, search_documents

BANNER = "100% SYNTHETIC DATA; SIMULATED IDENTITY: --role and --club are taken as given, not authenticated"


def _status(passage: Passage) -> str:
    if passage.status == "active":
        return "ACTIVE"
    if passage.superseded_by is None:
        return "SUPERSEDED, not current"
    return f"SUPERSEDED, not current: see {passage.superseded_by}"


def _changes(passage: Passage) -> str:
    changes = []
    if passage.removed_segments:
        changes.append(f"{passage.removed_segments} instruction-like segment(s) removed, possibly legitimate text")
    if passage.redactions:
        changes.append(f"{passage.redactions} personal-data-like value(s) redacted")
    if passage.spacing_changed:
        changes.append("spacing or line breaks changed")
    return "; ".join(changes)


def cmd_search(args: argparse.Namespace) -> int:
    try:
        response = search_documents(Principal(role=args.role, club_id=args.club), args.query)
    except SearchRefused as refused:
        print(f"refused: {refused.code}", file=sys.stderr)
        return 2
    if args.json:
        print(response.model_dump_json(indent=2))
        return 0
    print(BANNER)
    if response.outcome == "no_match":
        print("\nNo SOP you may read matches these keywords.")
    for p in response.passages:
        print(f"\n[{_status(p)}] {p.title}\n{p.doc_id}, version {p.version}\n{p.text}")
        if not p.verbatim:
            print(f"(Not verbatim. Changes to the source title or text: {_changes(p)})")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="document-assistant", description="Ironcrest Private Document Assistant (100% synthetic data)"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    find = sub.add_parser("search", help="keyword search over the SOPs a simulated role may read")
    find.add_argument("query")
    find.add_argument("--role", choices=ROLES, required=True, help="simulated role")
    find.add_argument("--club", choices=CLUB_IDS, required=True, help="simulated home club; does not narrow SOPs")
    find.add_argument("--json", action="store_true", help="print the response as JSON")
    find.set_defaults(func=cmd_search)
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
