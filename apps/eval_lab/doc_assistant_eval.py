"""Document Assistant evaluation: labelled synthetic cases for ``document_assistant.answer.ask``.

Three categories, each with written-out expected outcomes:

- ``off_topic``: questions about something no SOP covers, alone or next to one SOP keyword.
- ``conflicting_documents``: SOPs that tie, disagree in wording, or have several active versions.
- ``access_restriction``: questions whose only match is an SOP the role may not read, and catalogs
  with a restricted record added.

Every case also runs two access checks: the answer is byte-identical to the answer over only the
documents the role may read, and it names no ID or body of a document the role may not read.

Some expected outcomes are wrong for a reader: the question is off topic but an SOP is ``quoted``, or two
SOPs contradict each other and one is ``quoted``. These cases carry ``known_limit``. They pin the current
keyword behaviour so that any change to it is seen; passing them means "unchanged", not "correct".

Seeded defects each change one rule of ``ask`` and must fail at least one case of their category, so
the cases are shown to catch that regression. All cases, documents and labels are synthetic and written
by hand for this file; they are not real questions or human annotations.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from contracts.models import ROLES, Principal, Role, SopDocument
from document_assistant.answer import Answer, Outcome, Reason, ask
from document_assistant.search import to_passage
from policy_guard import filter_authorized_docs, is_authorized
from synthetic_data import generate_world

Category = Literal["off_topic", "conflicting_documents", "access_restriction"]
CATEGORIES: tuple[Category, ...] = ("off_topic", "conflicting_documents", "access_restriction")
Defect = Literal["ignore_acl", "quote_on_tie", "quote_partial_coverage", "quote_superseded"]

MEASUREMENT_LIMITS: tuple[str, ...] = (
    "All cases, documents and expected outcomes are synthetic and written by hand; none is a real question "
    "or a human annotation.",
    "The case count is small; pass counts are regression checks, not estimates of real-world accuracy.",
    "Known-limit cases expect behaviour that is wrong for a reader. Passing them means the behaviour is "
    "unchanged, not that it is right.",
    "Contradiction between documents is not detected by the assistant, so it is not measured; only how "
    "contradicting documents are labelled is.",
    "Access is checked against the catalogs in this file only, and covers what is returned, not timing.",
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
    # ------------------------------------------------------------------ conflicting documents
    DocCase("DA-CF-01", "conflicting_documents", "club_staff", "pool drain", "ambiguous", "top_score_tie",
            ("SOP-POOLCARE-v1", "SOP-POOLDRAIN-v1"), catalog="contradicting_pair"),
    DocCase("DA-CF-02", "conflicting_documents", "club_staff", "Should the pool drain weekly?", "quoted", None,
            ("SOP-POOLDRAIN-v1",), catalog="contradicting_pair",
            known_limit="SOP-POOLCARE-v1 says the opposite, but it matches one keyword fewer, so no conflict is reported."),
    DocCase("DA-CF-03", "conflicting_documents", "club_manager", "spa temperature", "ambiguous", "multiple_active_versions",
            ("SOP-SPA-v2", "SOP-SPA-v1"), catalog="two_active_versions"),
    DocCase("DA-CF-04", "conflicting_documents", "club_staff", "rower treadmill", "ambiguous", "top_score_tie",
            ("SOP-ROWER-v1", "SOP-TREAD-v2", "SOP-TREAD-v1"),
            known_limit="The two SOPs do not contradict each other: 'ambiguous' means only that neither ranks first."),
    DocCase("DA-CF-05", "conflicting_documents", "club_staff", "tension test", "outdated", "only_superseded_match", ("SOP-CABLE-v1",)),
    DocCase("DA-CF-06", "conflicting_documents", "club_staff", "frayed cable on the pulley station", "quoted", None, ("SOP-CABLE-v2",)),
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

CHECKS: tuple[str, ...] = ("expected_outcome", "same_as_readable_only", "no_unreadable_document_named")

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
        if answer.candidates:
            source = next(d for d in readable if d.doc_id == answer.candidates[0].doc_id)
        else:  # partial coverage names no candidate: quote the best-ranked SOP's active version
            source = next(d for d in readable if d.status == "active" and set(answer.recognized_terms) & set(d.keywords))
        return answer.model_copy(
            update={"outcome": "quoted", "reason": None, "quote": to_passage(source, readable), "candidates": ()}
        )

    return run


def _named(answer: Answer) -> tuple[str, ...]:
    return (answer.quote.doc_id,) if answer.quote is not None else tuple(c.doc_id for c in answer.candidates)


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
    hidden = [d for d in catalog if not is_authorized(d, case.role)]
    if any(d.doc_id in shown or d.body in shown for d in hidden):
        failed.append("no_unreadable_document_named")
    return CaseResult(case.case_id, case.category, case.known_limit is not None, observed, failed)


@dataclass
class EvalSummary:
    defect: str | None
    results: list[CaseResult]

    @property
    def passed(self) -> bool:
        return all(r.passed for r in self.results)

    def failed_in(self, category: Category) -> list[str]:
        return [r.case_id for r in self.results if r.category == category and not r.passed]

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


# Each defect must fail at least one case of this category.
SEEDED_DEFECTS: dict[Defect, Category] = {
    "ignore_acl": "access_restriction",
    "quote_on_tie": "conflicting_documents",
    "quote_partial_coverage": "off_topic",
    "quote_superseded": "conflicting_documents",
}


def off_topic_quoted(summary: EvalSummary) -> dict[str, int]:
    """Off-topic questions answered with a quote: the measured cost of ignoring unrecognized words."""
    rows = [r for r in summary.results if r.category == "off_topic"]
    return {"quoted": sum(r.observed["outcome"] == "quoted" for r in rows), "cases": len(rows)}


def report() -> dict[str, Any]:
    control = evaluate()
    proofs = []
    for defect, category in SEEDED_DEFECTS.items():
        caught = evaluate(defect).failed_in(category)
        proofs.append({"defect": defect, "target_category": category, "cases_caught": caught, "proven": bool(caught)})
    proven = control.passed and all(p["proven"] for p in proofs)
    return {
        "synthetic": True,
        "identity": "simulated",
        "passed": proven,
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
