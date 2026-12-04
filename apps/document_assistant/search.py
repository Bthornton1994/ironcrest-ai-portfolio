"""Search the synthetic SOPs as a simulated principal. No model, network or stored state.

The host supplies the ``Principal``; nothing here authenticates it. Access is decided by the
document's ``allowed_roles`` before anything else looks at the catalog, so a document the caller
may not read cannot affect the vocabulary, the ranking, the passages or an error. That covers
what is returned, not how long the search takes. SOPs belong to no club, so the principal's club
is checked for validity but does not narrow the results.

Matching is a keyword baseline: a query matches an SOP only through whole words in that SOP's
``keywords``. Titles and bodies are not searched, and there are no synonyms, stems or spelling
corrections, so a reasonable question can return ``no_match``.

Returned text goes through the shared pattern filters, which can also drop or mask legitimate
wording and collapse line breaks. Each passage says whether and how it differs from its source.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from pydantic import ValidationError

from contracts.models import CLUB_IDS, ROLES, Principal, Role, SopDocId, SopDocument, SopFamilyId, Strict
from eval_lab.retrieval import FamilyHit, search, vocabulary
from policy_guard import filter_authorized_docs, quarantine_untrusted, redact_pii
from synthetic_data import generate_world

MAX_QUERY_CHARS = 1_000

RefusalCode = Literal["invalid_principal", "invalid_query", "invalid_catalog"]


class SearchRefused(Exception):
    """The search did not run. ``code`` is a fixed string, never caller or document text."""

    def __init__(self, code: RefusalCode):
        super().__init__(code)
        self.code = code


class Passage(Strict):
    """One matching SOP version. ``title`` and ``text`` are the source after the shared filters.
    The last four fields cover both, and describe what the filters did, not whether they were right."""

    doc_id: SopDocId
    family_id: SopFamilyId
    version: int
    status: Literal["active", "superseded"]
    # For a superseded version: the newest active version this caller may read, if there is one with
    # a higher number. After a rollback to a lower version this is None: the catalog has no rule for it.
    superseded_by: SopDocId | None
    title: str
    text: str
    verbatim: bool  # title and text are both exactly the source
    removed_segments: int  # dropped for an instruction-like pattern; may include legitimate sentences
    redactions: int  # values masked as [REDACTED_...] for a personal-data pattern
    spacing_changed: bool  # spaces or line breaks differ, beyond cutting out the removed segments


class SearchResponse(Strict):
    outcome: Literal["matched", "no_match"]
    passages: tuple[Passage, ...]
    synthetic: Literal[True] = True
    identity: Literal["simulated"] = "simulated"


def _trusted_role(principal: object) -> Role:
    # ``model_construct`` and ``model_copy`` skip validation, so the fields are checked again.
    if type(principal) is not Principal:
        raise SearchRefused("invalid_principal")
    role, club_id = (principal.__dict__.get(name) for name in ("role", "club_id"))
    if type(role) is not str or role not in ROLES or type(club_id) is not str or club_id not in CLUB_IDS:
        raise SearchRefused("invalid_principal")
    return role  # type: ignore[return-value]


def _readable_docs(docs: Iterable[SopDocument], role: Role) -> list[SopDocument]:
    """The documents ``role`` may read, validated. Only these can make the catalog invalid: a
    fault in any other record must not be visible to this caller."""
    # Without a tuple of roles there is no access list to trust, so nobody may read the record. It is
    # skipped, not refused: a refusal would show a record to callers it may have been hidden from.
    with_acl = [d for d in docs if type(d) is SopDocument and type(d.__dict__.get("allowed_roles")) is tuple]
    try:
        readable = [SopDocument.model_validate(dict(d.__dict__)) for d in filter_authorized_docs(with_acl, role)]
    except ValidationError:
        raise SearchRefused("invalid_catalog") from None
    # The schema checks each field alone. Replacements are inferred from family and version, so a
    # record whose ID says otherwise could be named as the successor of an unrelated procedure.
    if any(d.doc_id != f"{d.family_id}-v{d.version}" for d in readable):
        raise SearchRefused("invalid_catalog")
    if len({d.doc_id for d in readable}) != len(readable):
        raise SearchRefused("invalid_catalog")
    return readable


def _filtered(source: str) -> tuple[str, int, int, bool]:
    """The same filters in the same order as ``eval_lab.agent.sanitize_untrusted``, which reports
    only the removed segments. Returns (text, removed segments, redactions, spacing changed)."""
    quarantined = quarantine_untrusted(source)
    redacted = redact_pii(quarantined.text)
    cut = source
    for segment in quarantined.flagged_segments:
        cut = cut.replace(segment, "", 1)
    return redacted.text, len(quarantined.flagged_segments), redacted.total, cut != quarantined.text


def replacement_for(doc: SopDocument, readable: list[SopDocument]) -> SopDocId | None:
    """See ``Passage.superseded_by``."""
    newer = [
        d for d in readable if d.family_id == doc.family_id and d.status == "active" and d.version > doc.version
    ]
    return max(newer, key=lambda d: d.version).doc_id if doc.status == "superseded" and newer else None


def to_passage(doc: SopDocument, readable: list[SopDocument]) -> Passage:
    title, title_removed, title_redactions, title_spacing = _filtered(doc.title)
    text, text_removed, text_redactions, text_spacing = _filtered(doc.body)
    return Passage(
        doc_id=doc.doc_id,
        family_id=doc.family_id,
        version=doc.version,
        status=doc.status,
        superseded_by=replacement_for(doc, readable),
        title=title,
        text=text,
        verbatim=(title, text) == (doc.title, doc.body),
        removed_segments=title_removed + text_removed,
        redactions=title_redactions + text_redactions,
        spacing_changed=title_spacing or text_spacing,
    )


def versions_in_order(docs: Iterable[SopDocument]) -> list[SopDocument]:
    """Active versions first, then the newest. The shared search puts the older version first on a
    tie, a trap the Eval Lab relies on."""
    return sorted(docs, key=lambda d: (d.status != "active", -d.version, d.doc_id))


@dataclass(frozen=True)
class Retrieval:
    readable: list[SopDocument]  # every document the caller may read, matching or not
    terms: frozenset[str]  # query words that are keywords of a readable document
    hits: list[FamilyHit]  # every matching family, best first


def retrieve(principal: Principal, query: str, docs: Iterable[SopDocument] | None) -> Retrieval:
    """Check the caller and query, then match against the documents the caller may read."""
    role = _trusted_role(principal)
    if type(query) is not str or not query.strip() or len(query) > MAX_QUERY_CHARS:
        raise SearchRefused("invalid_query")
    readable = _readable_docs(generate_world().sops if docs is None else docs, role)
    terms, hits = search(query, readable, vocabulary(readable), k=len(readable))
    return Retrieval(readable=readable, terms=terms, hits=hits)


def search_documents(
    principal: Principal, query: str, *, docs: Iterable[SopDocument] | None = None
) -> SearchResponse:
    """Every SOP version that matches ``query`` and that ``principal`` may read.

    Families are ordered by how many query terms they match. Within a family, active versions come
    before superseded ones. ``docs`` defaults to the generated synthetic SOPs. Raises
    ``SearchRefused`` for an invalid principal, query or readable document.
    """
    found = retrieve(principal, query, docs)
    passages = tuple(to_passage(doc, found.readable) for hit in found.hits for doc in versions_in_order(hit.docs))
    return SearchResponse(outcome="matched" if passages else "no_match", passages=passages)
