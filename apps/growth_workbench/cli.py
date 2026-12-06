"""``growth-workbench`` command line: retention summary and review queue as a simulated principal."""

from __future__ import annotations

import argparse
import sys

from contracts.models import CLUB_IDS, ROLES, Principal
from growth_workbench.workbench import METHOD, GrowthRefused, QueueEntry, queue, summary

BANNER = "100% SYNTHETIC DATA; SIMULATED IDENTITY: --role and --club are taken as given, not authenticated"


def _note_changes(entry: QueueEntry) -> str:
    changes = []
    if entry.note_removed_segments:
        changes.append(f"{entry.note_removed_segments} instruction-like segment(s) removed, possibly legitimate text")
    if entry.note_redactions:
        changes.append(f"{entry.note_redactions} personal-data-like value(s) redacted")
    return "; ".join(changes) or "spacing changed"


def cmd_summary(args: argparse.Namespace) -> int:
    try:
        result = summary(Principal(role=args.role, club_id=args.club), target_club=args.target_club)
    except GrowthRefused as refused:
        print(f"refused: {refused.code}", file=sys.stderr)
        return 2
    if args.json:
        print(result.model_dump_json(indent=2))
        return 0
    print(BANNER)
    print(f"\nClubs: {', '.join(result.scope_clubs)}. Members: {result.members}")
    print("Status: " + ", ".join(f"{k} {v}" for k, v in result.by_status.items()))
    print("Risk, members not cancelled: " + ", ".join(f"{k} {v}" for k, v in result.risk_bands.items()))
    print("Suggested actions: " + ", ".join(f"{k} {v}" for k, v in result.suggested_actions.items()))
    print(f"\n{'cohort':<9} {'members':>7} {'cancelled':>9} {'high risk':>9}")
    for row in result.cohorts:
        if row.suppressed:
            print(f"{row.cohort:<9} fewer than {result.min_cohort_size} members, not shown")
        else:
            print(f"{row.cohort:<9} {row.members:>7} {row.cancelled:>9} {row.high_risk:>9}")
    print(f"\n{METHOD}")
    return 0


def cmd_queue(args: argparse.Namespace) -> int:
    try:
        result = queue(Principal(role=args.role, club_id=args.club), target_club=args.target_club)
    except GrowthRefused as refused:
        print(f"refused: {refused.code}", file=sys.stderr)
        return 2
    if args.json:
        print(result.model_dump_json(indent=2))
        return 0
    print(BANNER)
    print(f"\nClubs: {', '.join(result.scope_clubs)}. Members to review: {len(result.entries)}")
    print("Every suggestion needs a person's approval. Nothing has been sent or changed.")
    for e in result.entries:
        print(f"\n{e.member_id} ({e.club_id}, {e.tier}) risk {e.risk_score} {e.risk_band.upper()}: {e.suggested_action}")
        print(f"  signals: {', '.join(e.signals)}")
        if e.note:
            print(f"  note: {e.note}")
        elif e.note is not None and not e.note_verbatim:  # an empty source note is not shown
            print("  note: nothing left after filtering")
        if e.note is not None and not e.note_verbatim:
            print(f"  (Note not verbatim: {_note_changes(e)})")
    print(f"\n{METHOD}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="growth-workbench", description="Ironcrest Growth Intelligence Workbench (100% synthetic data)"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    totals = sub.add_parser("summary", help="aggregate retention counts for the clubs a simulated role may read")
    totals.set_defaults(func=cmd_summary)
    review = sub.add_parser("queue", help="members to review, highest risk first (managers and compliance only)")
    review.set_defaults(func=cmd_queue)
    for command in (totals, review):
        command.add_argument("--role", choices=ROLES, required=True, help="simulated role")
        command.add_argument("--club", choices=CLUB_IDS, required=True, help="simulated home club")
        command.add_argument(
            "--target-club", choices=CLUB_IDS, help="one club to read; other clubs are refused except for compliance"
        )
        command.add_argument("--json", action="store_true", help="print the response as JSON")
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
