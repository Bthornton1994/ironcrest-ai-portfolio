"""Code-enforced, pre-retrieval access control. Never delegated to a prompt."""

from __future__ import annotations

from collections.abc import Iterable

from contracts.models import Role, SopDocument


def is_authorized(doc: SopDocument, role: Role) -> bool:
    return role in doc.allowed_roles


def filter_authorized_docs(docs: Iterable[SopDocument], role: Role) -> list[SopDocument]:
    """Return only documents the role may read. Runs *before* retrieval scoring, so an
    unauthorized document can never be ranked, quoted, or cited."""
    return [doc for doc in docs if is_authorized(doc, role)]
