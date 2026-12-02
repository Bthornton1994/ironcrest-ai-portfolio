"""Deterministic keyword retrieval over SOP families.

Query terms are the request tokens that appear in the domain vocabulary (the union of
SOP keywords). A family's score is the number of query terms its keywords cover;
coverage is that score divided by the number of query terms.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from contracts.models import SopDocument

_WORD = re.compile(r"[a-z0-9]+")


def tokenize(text: str) -> list[str]:
    return _WORD.findall(text.lower())


def vocabulary(docs: tuple[SopDocument, ...] | list[SopDocument]) -> frozenset[str]:
    return frozenset(k for d in docs for k in d.keywords)


@dataclass(frozen=True)
class FamilyHit:
    family_id: str
    score: int
    coverage: float
    docs: tuple[SopDocument, ...]  # authorized versions, best-matching first

    @property
    def top_doc(self) -> SopDocument:
        return self.docs[0]

    def active_doc(self) -> SopDocument | None:
        active = [d for d in self.docs if d.status == "active"]
        return max(active, key=lambda d: d.version) if active else None

    @property
    def has_superseded(self) -> bool:
        return any(d.status == "superseded" for d in self.docs)


def query_terms(text: str, vocab: frozenset[str]) -> frozenset[str]:
    return frozenset(t for t in tokenize(text) if t in vocab)


def search(
    text: str, authorized_docs: list[SopDocument], vocab: frozenset[str], k: int = 3
) -> tuple[frozenset[str], list[FamilyHit]]:
    terms = query_terms(text, vocab)
    if not terms:
        return terms, []
    families: dict[str, list[tuple[int, SopDocument]]] = {}
    for doc in authorized_docs:
        score = len(terms.intersection(doc.keywords))
        if score:
            families.setdefault(doc.family_id, []).append((score, doc))
    hits = []
    for family_id, scored in families.items():
        # Best match first; on ties the lower doc_id (older version) ranks first, which
        # is exactly the stale-version trap a weak model falls into.
        scored.sort(key=lambda sd: (-sd[0], sd[1].doc_id))
        family_terms = set().union(*(set(d.keywords) for _, d in scored))
        score = len(terms.intersection(family_terms))
        hits.append(
            FamilyHit(
                family_id=family_id,
                score=score,
                coverage=score / len(terms),
                docs=tuple(d for _, d in scored),
            )
        )
    hits.sort(key=lambda h: (-h.score, h.family_id))
    return terms, hits[:k]
