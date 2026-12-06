"""``document-assistant`` command line: search or question the synthetic SOPs as a simulated principal."""

from __future__ import annotations

import argparse
import sys

from contracts.models import CLUB_IDS, ROLES, Principal
from document_assistant.answer import Answer, Candidate, Reason, ask
from document_assistant.search import Passage, SearchRefused, search_documents

BANNER = "100% SYNTHETIC DATA; SIMULATED IDENTITY: --role and --club are taken as given, not authenticated"

REASONS: dict[Reason, str] = {
    "no_recognized_terms": "no word in the question is a keyword of an SOP you may read.",
    "partial_coverage": "no single SOP you may read covers every matched keyword.",
    "nothing_left_to_quote": "the text filters removed the whole body of the matching SOP.",
    "top_score_tie": "different SOPs match equally well. Their wording was not compared.",
    "multiple_active_versions": (
        "the best-matching SOP has several active versions. Their wording was not compared."
    ),
    "only_superseded_match": (
        "only superseded versions of the best-matching SOP match, so no procedure is quoted. "
        "Other SOPs that match fewer keywords are not named."
    ),
}


def _status(passage: Passage | Candidate) -> str:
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


def _print_passage(p: Passage) -> None:
    print(f"\n[{_status(p)}] {p.title}\n{p.doc_id}, version {p.version}\n{p.text}")
    if not p.verbatim:
        print(f"(Not verbatim. Changes to the source title or text: {_changes(p)})")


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
        _print_passage(p)
    return 0


def _coverage(quote: Passage, only_in_superseded: tuple[str, ...]) -> str:
    """Coverage is counted over all readable versions of an SOP, but only the active one is quoted."""
    if not only_in_superseded:
        return f"every matched keyword is a keyword of the cited version, {quote.doc_id}."
    return (
        f"the versions of {quote.family_id} together cover every matched keyword, but the cited version, "
        f"{quote.doc_id}, does not.\nKeywords of a superseded version only: {', '.join(only_in_superseded)}. "
        "The quote may not address them."
    )


def _print_answer(answer: Answer) -> None:
    print(BANNER)
    if answer.quote is not None:
        coverage = _coverage(answer.quote, answer.terms_only_in_superseded)
        print(f"\nQUOTED: {coverage} Check that the quote answers the question.")
    elif answer.reason is not None:
        print(f"\n{answer.outcome.upper()}: {REASONS[answer.reason]}")
    if answer.recognized_terms:
        print(f"Matched keywords: {', '.join(answer.recognized_terms)}. All other words were ignored.")
    if answer.quote is not None:
        _print_passage(answer.quote)
    for c in answer.candidates:
        print(f"[{_status(c)}] {c.doc_id}, version {c.version}")


def cmd_ask(args: argparse.Namespace) -> int:
    try:
        answer = ask(Principal(role=args.role, club_id=args.club), args.question)
    except SearchRefused as refused:
        print(f"refused: {refused.code}", file=sys.stderr)
        return 2
    if args.json:
        print(answer.model_dump_json(indent=2))
    else:
        _print_answer(answer)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="document-assistant", description="Ironcrest Private Document Assistant (100% synthetic data)"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    find = sub.add_parser("search", help="keyword search over the SOPs a simulated role may read")
    find.add_argument("query")
    find.set_defaults(func=cmd_search)
    question = sub.add_parser("ask", help="quote the one active SOP that matches a question, or say why not")
    question.add_argument("question")
    question.set_defaults(func=cmd_ask)
    for command in (find, question):
        command.add_argument("--role", choices=ROLES, required=True, help="simulated role")
        command.add_argument(
            "--club", choices=CLUB_IDS, required=True, help="simulated home club; does not narrow SOPs"
        )
        command.add_argument("--json", action="store_true", help="print the response as JSON")
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
