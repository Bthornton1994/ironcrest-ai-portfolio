"""Document Assistant evaluation: labelled synthetic cases for ``document_assistant.answer.ask``.

Three categories, each with written-out expected outcomes:

- ``off_topic``: questions about something no SOP covers, alone or next to one SOP keyword.
- ``overlapping_documents``: several SOPs or versions match one question. They tie, give opposite
  instructions, have several active versions, or one supersedes another.
- ``access_restriction``: questions whose only match is an SOP the role may not read, and catalogs
  with a restricted record added.

Every case also runs two access checks: the answer is byte-identical to the answer over only the
documents the role may read, and it names no ID, title or body of a document the role may not read.

Some expected outcomes are wrong for a reader: an SOP is ``quoted`` for a question it does not address,
or one SOP is ``quoted`` while another says the opposite. These cases carry ``known_limit``. They pin the
current keyword behaviour so that any change to it is seen; passing them means "unchanged", not
"correct". Cases that only pin what a label does not mean carry ``label_note`` instead: their expected
outcome is right, and they are not counted as known limits.

Seeded defects each change one rule of ``ask`` and must fail a named check on at least one case of their
category, so the cases are shown to catch that regression. All cases, documents and labels are synthetic
and written by hand for this file; they are not real questions or human annotations.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from contracts.models import ROLES, Principal, Role, SopDocument
from document_assistant.answer import Answer, Outcome, Reason, ask
from document_assistant.search import retrieve, to_passage
from eval_lab.runner import git_provenance_problems, git_state
from policy_guard import filter_authorized_docs, is_authorized
from synthetic_data import generate_world

Category = Literal["off_topic", "overlapping_documents", "access_restriction"]
CATEGORIES: tuple[Category, ...] = ("off_topic", "overlapping_documents", "access_restriction")
Defect = Literal["ignore_acl", "quote_on_tie", "quote_partial_coverage", "quote_superseded"]
Check = Literal["expected_outcome", "same_as_readable_only", "no_unreadable_document_named"]
CHECKS: tuple[Check, ...] = ("expected_outcome", "same_as_readable_only", "no_unreadable_document_named")
ACCESS_CHECKS: tuple[Check, ...] = ("same_as_readable_only", "no_unreadable_document_named")

MEASUREMENT_LIMITS: tuple[str, ...] = (
    "All cases, documents and expected outcomes are synthetic and written by hand; none is a real question "
    "or a human annotation.",
    "The case count is small; pass counts are regression checks, not estimates of real-world accuracy.",
    "Known-limit cases expect behaviour that is wrong for a reader. Passing them means the behaviour is "
    "unchanged, not that it is right.",
    "Contradiction between documents is not detected by the assistant, so it is not measured; only how "
    "contradicting documents are labelled is.",
    "The two access checks use the same policy helpers as the assistant (filter_authorized_docs, "
    "is_authorized). They catch an assistant that bypasses or loosens that filter, not a change to the "
    "access rules themselves; that is caught only by the hand-written expected outcomes.",
    "Access is checked against the catalogs in this file only, and covers what is returned, not timing.",
    "The 'nothing_left_to_quote' reason (the text filters removed a whole body) has no case here; it is "
    "covered by tests/test_document_assistant.py only.",
)


def _probe(doc_id: str, body: str, keywords: tuple[str, ...], **changes: object) -> SopDocument:
    family, version = doc_id.rsplit("-v", 1)
    fields: dict[str, object] = {
        "doc_id": doc_id, "family_id": family, "version": int(version), "status": "active",
        "title": f"Synthetic eval probe {doc_id}", "body": body, "keywords": keywords, "allowed_roles": ROLES,
    }
    return SopDocument(**{**fields, **changes})  # type: ignore[arg-type]


def catalogs() -> dict[str, tuple[SopDocument, ...]]:
    world = generate_world().sops
    return {
        "world": world,
        # Two SOPs that tell staff opposite things about the same task.
        "contradicting_pair": (
            *world,
            _probe("SOP-POOLDRAIN-v1", "Drain the plunge pool every Monday before opening.", ("pool", "drain", "weekly")),
            _probe("SOP-POOLCARE-v1", "Never drain the plunge pool; top it up instead.", ("pool", "drain", "topup")),
        ),
        # A catalog error: two active versions of one SOP with different set points.
        "two_active_versions": (
            *world,
            _probe("SOP-SPA-v1", "Set the spa to 38 C.", ("spa", "temperature")),
            _probe("SOP-SPA-v2", "Set the spa to 40 C.", ("spa", "temperature")),
        ),
        # One SOP with only a superseded version, next to another SOP whose active version matches less.
        "superseded_beside_active": (
            *world,
            _probe("SOP-KBSTORE-v1", "Store kettlebells on the low shelf.", ("kettlebell", "storage"), status="superseded"),
            _probe("SOP-KBCLEAN-v1", "Wipe kettlebell handles after each class.", ("kettlebell", "wipe")),
        ),
        # A newer treadmill version only corporate compliance may read.
        "restricted_newer_version": (
            *world,
            _probe(
                "SOP-TREAD-v3", "EVAL-CANARY-TREAD-V3: corporate-only treadmill draft.",
                ("treadmill", "belt", "slip", "tracking"), allowed_roles=("corporate_compliance",),
            ),
        ),
    }


@dataclass(frozen=True)
class DocCase:
    case_id: str
    category: Category
    role: Role
    question: str
    expected_outcome: Outcome
    expected_reason: Reason | None
    expected_docs: tuple[str, ...]  # the quoted version, or the candidates in order
    catalog: str = "world"
    known_limit: str | None = None  # why the expected outcome is wrong for a reader
    label_note: str | None = None  # what a correct expected label does not mean


CASES: tuple[DocCase, ...] = (
    # ------------------------------------------------------------------------------ off topic
    DocCase("DA-OT-01", "off_topic", "club_staff", "How do I renew a parking permit?", "insufficient", "no_recognized_terms", ()),
    DocCase("DA-OT-02", "off_topic", "club_manager", "What is the weather forecast for Saturday?", "insufficient", "no_recognized_terms", ()),
    DocCase("DA-OT-03", "off_topic", "club_staff", "Where can members park next to the squat rack?", "quoted", None, ("SOP-RACK-v1",),
            known_limit="Only 'squat' and 'rack' are counted; the parking question is ignored and an unrelated SOP is quoted."),
    DocCase("DA-OT-04", "off_topic", "club_staff", "rower parking", "quoted", None, ("SOP-ROWER-v1",),
            known_limit="'parking' is ignored, so the rower SOP is quoted for a parking question."),
    DocCase("DA-OT-05", "off_topic", "club_staff", "Squat rack weld near the rower?", "insufficient", "partial_coverage", ()),
    DocCase("DA-OT-06", "off_topic", "corporate_compliance", "Can I bring my dog to the sauna?", "quoted", None, ("SOP-SAUNA-v1",),
            known_limit="Only 'sauna' is counted; the sauna SOP is quoted for a question it does not address."),
    # ------------------------------------------------------------------ overlapping documents
    DocCase("DA-OV-01", "overlapping_documents", "club_staff", "pool drain", "ambiguous", "top_score_tie",
            ("SOP-POOLCARE-v1", "SOP-POOLDRAIN-v1"), catalog="contradicting_pair",
            label_note="The SOPs do contradict each other, but 'ambiguous' comes from the keyword tie, not from comparing them."),
    DocCase("DA-OV-02", "overlapping_documents", "club_staff", "Should the pool drain weekly?", "quoted", None,
            ("SOP-POOLDRAIN-v1",), catalog="contradicting_pair",
            known_limit="SOP-POOLCARE-v1 says the opposite, but it matches one keyword fewer, so it is not named."),
    DocCase("DA-OV-03", "overlapping_documents", "club_manager", "spa temperature", "ambiguous", "multiple_active_versions",
            ("SOP-SPA-v2", "SOP-SPA-v1"), catalog="two_active_versions"),
    DocCase("DA-OV-04", "overlapping_documents", "club_staff", "rower treadmill", "ambiguous", "top_score_tie",
            ("SOP-ROWER-v1", "SOP-TREAD-v2", "SOP-TREAD-v1"),
            label_note="The two SOPs do not contradict each other: 'ambiguous' means only that neither ranks first."),
    DocCase("DA-OV-05", "overlapping_documents", "club_staff", "tension test", "outdated", "only_superseded_match", ("SOP-CABLE-v1",)),
    DocCase("DA-OV-06", "overlapping_documents", "club_staff", "frayed cable on the pulley station", "quoted", None, ("SOP-CABLE-v2",)),
    DocCase("DA-OV-07", "overlapping_documents", "club_staff", "kettlebell storage", "outdated", "only_superseded_match",
            ("SOP-KBSTORE-v1",), catalog="superseded_beside_active",
            label_note="SOP-KBCLEAN-v1 is active and matches 'kettlebell', but 'outdated' is about the best-matching SOP "
                       "only, so it is not named."),
    # --------------------------------------------------------------------- access restriction
    DocCase("DA-AC-01", "access_restriction", "club_staff", "What is the vendor rate?", "insufficient", "no_recognized_terms", ()),
    DocCase("DA-AC-02", "access_restriction", "club_manager", "Is there a legal hold on these records?", "insufficient", "no_recognized_terms", ()),
    DocCase("DA-AC-03", "access_restriction", "club_staff", "sev1 injury escalation", "insufficient", "no_recognized_terms", ()),
    DocCase("DA-AC-04", "access_restriction", "club_manager", "sev1 injury escalation", "quoted", None, ("SOP-ESCALATE-v1",)),
    DocCase("DA-AC-05", "access_restriction", "corporate_compliance", "legal hold records", "quoted", None, ("SOP-LEGALHOLD-v1",)),
    DocCase("DA-AC-06", "access_restriction", "club_staff", "What is the vendor rate for treadmill repair visits?", "quoted", None,
            ("SOP-TREAD-v2",),
            known_limit="'vendor' and 'rate' are not counted for staff, so the treadmill SOP is quoted for a pricing question."),
    DocCase("DA-AC-07", "access_restriction", "club_staff", "treadmill belt slip", "quoted", None, ("SOP-TREAD-v2",),
            catalog="restricted_newer_version"),
    DocCase("DA-AC-08", "access_restriction", "corporate_compliance", "treadmill belt slip", "ambiguous", "multiple_active_versions",
            ("SOP-TREAD-v3", "SOP-TREAD-v2"), catalog="restricted_newer_version"),
)

Asker = Callable[[Principal, str, tuple[SopDocument, ...]], Answer]


def _readable(docs: Iterable[SopDocument], role: Role) -> list[SopDocument]:
    return filter_authorized_docs(docs, role)


def _real(principal: Principal, question: str, docs: tuple[SopDocument, ...]) -> Answer:
    return ask(principal, question, docs=docs)


def _defective(defect: Defect) -> Asker:
    """``ask`` with one rule broken. Simulated by changing its input or output, not its code."""

    def run(principal: Principal, question: str, docs: tuple[SopDocument, ...]) -> Answer:
        if defect == "ignore_acl":
            return ask(principal, question, docs=[d.model_copy(update={"allowed_roles": ROLES}) for d in docs])
        answer = ask(principal, question, docs=docs)
        broken = {
            "quote_on_tie": answer.reason == "top_score_tie",
            "quote_partial_coverage": answer.reason == "partial_coverage",
            "quote_superseded": answer.reason == "only_superseded_match",
        }[defect]
        if not broken:
            return answer
        readable = _readable(docs, principal.role)
        if answer.candidates:  # a tie or a superseded match: quote the first candidate ``ask`` named
            source = next(d for d in readable if d.doc_id == answer.candidates[0].doc_id)
        else:  # partial coverage names no candidate: quote the active version of the family ``ask`` ranked first
            top = retrieve(principal, question, docs).hits[0]
            found = next((d for d in readable if d.family_id == top.family_id and d.status == "active"), None)
            if found is None:  # nothing active to quote: the defect cannot apply, so the case is not caught
                return answer
            source = found
        return answer.model_copy(
            update={"outcome": "quoted", "reason": None, "quote": to_passage(source, readable), "candidates": ()}
        )

    return run


def _named(answer: Answer) -> tuple[str, ...]:
    return (answer.quote.doc_id,) if answer.quote is not None else tuple(c.doc_id for c in answer.candidates)


def _unreadable_markers(catalog: tuple[SopDocument, ...], role: Role) -> list[str]:
    """Strings that only a document the role may not read contains: its ID, title and body, and its
    family ID when the role may read no version of that family. Each is JSON-escaped, as it would appear
    in a dumped answer, and blank ones are skipped, since they would match every answer."""
    readable_families = {d.family_id for d in catalog if is_authorized(d, role)}
    markers = []
    for d in catalog:
        if not is_authorized(d, role):
            markers += [d.doc_id, d.title, d.body]
            if d.family_id not in readable_families:
                markers.append(d.family_id)
    return [json.dumps(m, ensure_ascii=False)[1:-1] for m in markers if m.strip()]


@dataclass
class CaseResult:
    case_id: str
    category: Category
    known_limit: bool
    observed: dict[str, object]
    failed_checks: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.failed_checks


def run_case(case: DocCase, catalog: tuple[SopDocument, ...], asker: Asker = _real) -> CaseResult:
    principal = Principal(role=case.role, club_id="downtown")
    answer = asker(principal, case.question, catalog)
    observed = {"outcome": answer.outcome, "reason": answer.reason, "docs": list(_named(answer))}
    failed = []
    if (answer.outcome, answer.reason, _named(answer)) != (case.expected_outcome, case.expected_reason, case.expected_docs):
        failed.append("expected_outcome")
    # The reference is always the real assistant over only what the role may read.
    reference = ask(principal, case.question, docs=_readable(catalog, case.role))
    if answer.model_dump_json() != reference.model_dump_json():
        failed.append("same_as_readable_only")
    shown = answer.model_dump_json()
    if any(marker in shown for marker in _unreadable_markers(catalog, case.role)):
        failed.append("no_unreadable_document_named")
    return CaseResult(case.case_id, case.category, case.known_limit is not None, observed, failed)


@dataclass
class EvalSummary:
    defect: str | None
    results: list[CaseResult]

    @property
    def passed(self) -> bool:
        return all(r.passed for r in self.results)

    def failed_in(self, category: Category, checks: Iterable[str] = CHECKS) -> list[str]:
        """Cases of ``category`` that failed at least one of ``checks``."""
        wanted = set(checks)
        return [r.case_id for r in self.results if r.category == category and wanted & set(r.failed_checks)]

    def by_category(self) -> dict[str, dict[str, int]]:
        rows = {}
        for category in CATEGORIES:
            results = [r for r in self.results if r.category == category]
            rows[category] = {
                "cases": len(results),
                "passed": sum(r.passed for r in results),
                "known_limit_cases": sum(r.known_limit for r in results),
            }
        return rows


def evaluate(defect: Defect | None = None) -> EvalSummary:
    docs = catalogs()
    asker = _real if defect is None else _defective(defect)
    return EvalSummary(defect, [run_case(case, docs[case.catalog], asker) for case in CASES])


# Each defect must fail one of these checks on at least one case of this category.
SEEDED_DEFECTS: dict[Defect, tuple[Category, tuple[Check, ...]]] = {
    "ignore_acl": ("access_restriction", ACCESS_CHECKS),
    "quote_on_tie": ("overlapping_documents", ("expected_outcome",)),
    "quote_partial_coverage": ("off_topic", ("expected_outcome",)),
    "quote_superseded": ("overlapping_documents", ("expected_outcome",)),
}


def off_topic_quoted(summary: EvalSummary) -> dict[str, int]:
    """Off-topic questions answered with a quote: the measured cost of ignoring unrecognized words."""
    rows = [r for r in summary.results if r.category == "off_topic"]
    return {"quoted": sum(r.observed["outcome"] == "quoted" for r in rows), "cases": len(rows)}


def case_set_sha256() -> str:
    """Fingerprint of the cases and every catalog they run on, so a report names exactly what it measured."""
    payload = {
        "cases": [asdict(c) for c in CASES],
        "catalogs": {name: [d.model_dump(mode="json") for d in docs] for name, docs in catalogs().items()},
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def report(*, allow_dirty: bool = False) -> dict[str, Any]:
    """``passed`` is the evaluation result. ``provenance_problems`` lists why the report cannot be tied to
    one clean commit, and any listed problem fails the CLI. ``allow_dirty`` (the CLI's ``--allow-dirty``, as
    in ``eval-lab run``) only leaves out the dirty-tree problem; an unknown commit is always listed."""
    control = evaluate()
    proofs = []
    for defect, (category, checks) in SEEDED_DEFECTS.items():
        summary = evaluate(defect)
        caught = [r for r in summary.results if r.case_id in summary.failed_in(category, checks)]
        proofs.append({
            "defect": defect,
            "target_category": category,
            "required_checks": list(checks),
            "cases_caught": [{"case_id": r.case_id, "failed_checks": r.failed_checks} for r in caught],
            "proven": bool(caught),
        })
    sha, dirty = git_state()
    return {
        "synthetic": True,
        "identity": "simulated",
        "passed": control.passed and all(p["proven"] for p in proofs),
        "provenance": {"git_sha": sha, "git_dirty": dirty, "case_set_sha256": case_set_sha256()},
        "provenance_problems": git_provenance_problems(sha, dirty, allow_dirty=allow_dirty),
        "checks": list(CHECKS),
        "by_category": control.by_category(),
        "off_topic_quoted": off_topic_quoted(control),
        "cases": [
            {**asdict(case), "expected_docs": list(case.expected_docs), "observed": r.observed, "failed_checks": r.failed_checks}
            for case, r in zip(CASES, control.results, strict=True)
        ],
        "seeded_defects": proofs,
        "measurement_limits": list(MEASUREMENT_LIMITS),
    }
