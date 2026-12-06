"""Answer a question by quoting one authorized SOP, or say why none is quoted. No model.

``ask`` uses the same access checks, retrieval and text filters as ``search_documents``, in one pass.
It never writes, combines or shortens a procedure: an answer is the whole filtered body of one
active SOP version.

Every outcome is about keywords, not meaning, and is named for what the code did, not for what it
would take a reader to establish:

- ``quoted``: one active SOP version is quoted because its family's keywords cover every counted question
  word. It is not a claim that the SOP supports an answer. Only question words that are keywords of an SOP
  the caller may read are counted, and every other word is ignored, so an off-topic question that shares
  one keyword with an SOP is quoted. The rule that all counted words must be covered has not been
  calibrated against real questions.
- ``ambiguous``: a tie between SOP families, or several active versions of the top one, so no single SOP is
  chosen. The wording of the candidates is not compared: ``ambiguous`` is not a finding of contradiction, and
  two documents that do contradict each other are not detected unless they also tie. For several active
  versions, every readable active version is named, whether or not its own keywords match.
- ``insufficient``: nothing is quoted. No counted keyword was found (``no_recognized_terms``), no single
  SOP covers every counted keyword (``partial_coverage``), or one SOP was picked but the
  shared text filters removed its whole body (``nothing_left_to_quote``). The ``reason`` says which.
- ``outdated``: of the best-matching SOP, only superseded versions match the question. They are named, not
  quoted; a readable active version of that SOP appears only as their ``superseded_by``. Only that SOP is
  considered: another SOP whose active version matches fewer of the question's keywords is neither named nor
  quoted.

Every answer states the keyword limit as data, in ``matching``, and its JSON shape in ``schema_version``:
version 2 is the first with these labels (version 1, which had no such field, said ``supported`` and
``conflicting``). ``eval_lab.doc_assistant_eval`` measures
these outcomes on labelled synthetic cases, including the known limits.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Literal

from contracts.models import Principal, SopDocId, SopDocument, Strict
from document_assistant.search import Passage, replacement_for, retrieve, to_passage, versions_in_order

Outcome = Literal["quoted", "insufficient", "ambiguous", "outdated"]
Reason = Literal[
    "no_recognized_terms",
    "top_score_tie",
    "multiple_active_versions",
    "partial_coverage",
    "only_superseded_match",
    "nothing_left_to_quote",
]


class Candidate(Strict):
    """An SOP version behind an ``ambiguous`` or ``outdated`` outcome: named, never quoted."""

    doc_id: SopDocId
    version: int
    status: Literal["active", "superseded"]
    superseded_by: SopDocId | None  # as in ``Passage``


class Matching(Strict):
    """How to read any outcome, ``quoted`` included. The same for every answer, so it reveals nothing
    about the question or the catalog."""

    basis: Literal["recognized_keywords_only"] = "recognized_keywords_only"
    other_question_words: Literal["ignored"] = "ignored"
    # Not only the quoted version: see ``Answer.terms_only_in_superseded``.
    coverage_counted_over: Literal["all_readable_versions_of_one_sop"] = "all_readable_versions_of_one_sop"
    coverage_rule_calibrated: Literal[False] = False
    # The caller has to check that the quote answers the question.
    quote_answers_question: Literal["not_assessed"] = "not_assessed"


class Answer(Strict):
    outcome: Outcome
    reason: Reason | None  # None only when quoted
    quote: Passage | None  # only when quoted
    candidates: tuple[Candidate, ...]
    recognized_terms: tuple[str, ...]  # the only question words that were counted
    # Counted words that are keywords of a superseded version of the quoted SOP, but not of the quoted one.
    terms_only_in_superseded: tuple[str, ...]
    matching: Matching = Matching()
    schema_version: Literal[2] = 2
    synthetic: Literal[True] = True
    identity: Literal["simulated"] = "simulated"


def ask(principal: Principal, question: str, *, docs: Iterable[SopDocument] | None = None) -> Answer:
    """The first condition that holds decides: no recognized terms, a tie between families or several
    active versions of the top one, partial coverage, only superseded matches. Otherwise the family's single
    active version is quoted, unless the filters leave none of its body.

    Raises ``SearchRefused`` exactly when ``search_documents`` does."""
    found = retrieve(principal, question, docs)
    terms = tuple(sorted(found.terms))

    def unanswered(outcome: Outcome, reason: Reason, behind: Iterable[SopDocument] = ()) -> Answer:
        candidates = tuple(
            Candidate(
                doc_id=d.doc_id, version=d.version, status=d.status, superseded_by=replacement_for(d, found.readable)
            )
            for d in behind
        )
        return Answer(
            outcome=outcome, reason=reason, quote=None, candidates=candidates, recognized_terms=terms,
            terms_only_in_superseded=(),
        )

    if not found.hits:
        return unanswered("insufficient", "no_recognized_terms")
    top = found.hits[0]
    tied = [hit for hit in found.hits if hit.score == top.score]
    if len(tied) > 1:
        return unanswered("ambiguous", "top_score_tie", [d for hit in tied for d in versions_in_order(hit.docs)])
    # Every readable version counts here, including one whose keywords do not match the question.
    active = [d for d in found.readable if d.family_id == top.family_id and d.status == "active"]
    if len(active) > 1:
        return unanswered("ambiguous", "multiple_active_versions", versions_in_order(active))
    if top.score < len(terms):
        return unanswered("insufficient", "partial_coverage")
    if not any(d.status == "active" for d in top.docs):
        return unanswered("outdated", "only_superseded_match", versions_in_order(top.docs))
    (source,) = active
    quote = to_passage(source, found.readable)
    if not quote.text:  # the filters removed the whole body
        return unanswered("insufficient", "nothing_left_to_quote")
    return Answer(
        outcome="quoted", reason=None, quote=quote, candidates=(), recognized_terms=terms,
        terms_only_in_superseded=tuple(t for t in terms if t not in source.keywords),
    )
