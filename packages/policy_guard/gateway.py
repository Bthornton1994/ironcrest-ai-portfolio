"""Deterministic, default-deny policy gateway for agent tool calls.

A request is *who* (an agent acting for a trusted caller), *what* (the tool), *which record* (the
club that owns it) and *context* (the work-order priority). Rules are plain data, not code, so the
whole policy can be read, hashed and compared. Their order never matters:

1. any matching ``forbid`` wins,
2. otherwise any matching ``require_approval`` wins,
3. otherwise a matching ``permit`` allows the call,
4. otherwise the answer is ``forbid``.

The gateway only decides. ``control_center`` enforces the decision before any handler runs.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from typing import Literal

from contracts.models import ClubId, Principal, Role
from policy_guard.tools import ROLE_ALLOWLIST

Effect = Literal["permit", "require_approval", "forbid"]
# How the caller's club relates to the club that owns the record. ``unresolved`` means that the
# record does not exist or the request contradicts it.
ClubRelation = Literal["own_club", "cross_club", "unresolved"]

POLICY_VERSION = "ironcrest-control-v1"

# Everything else changes state or releases restricted data, including any tool added later.
READ_TOOLS = frozenset({"search_sops", "get_incident"})

# The evaluation agent never gets ``escalate_incident`` as club staff. Here staff may ask for it,
# because the gateway holds the call until an operator approves it.
GATEWAY_ALLOWLIST: dict[Role, frozenset[str]] = {
    **ROLE_ALLOWLIST,
    "club_staff": ROLE_ALLOWLIST["club_staff"] | {"escalate_incident"},
}


@dataclass(frozen=True)
class PolicyRequest:
    agent_id: str
    on_behalf_of: Principal
    action: str
    resource_club: ClubId | None  # from the stored record, never from what the caller claims
    priority: str | None = None

    @property
    def relation(self) -> ClubRelation:
        if self.resource_club is None:
            return "unresolved"
        return "own_club" if self.resource_club == self.on_behalf_of.club_id else "cross_club"


@dataclass(frozen=True)
class PolicyRule:
    """Matches when every condition holds. An empty condition matches anything."""

    rule_id: str
    effect: Effect
    reason: str
    actions: tuple[str, ...] = ()
    roles: tuple[Role, ...] = ()
    relations: tuple[ClubRelation, ...] = ()
    priorities: tuple[str, ...] = ()

    def matches(self, request: PolicyRequest) -> bool:
        return (
            (not self.actions or request.action in self.actions)
            and (not self.roles or request.on_behalf_of.role in self.roles)
            and (not self.relations or request.relation in self.relations)
            and (not self.priorities or request.priority in self.priorities)
        )


_CONDITIONS = ("actions", "roles", "relations", "priorities")  # each one is a set: order means nothing


@dataclass(frozen=True)
class PolicyDecision:
    effect: Effect
    rule_ids: tuple[str, ...]  # the rules that decided; empty when nothing matched
    reasons: tuple[str, ...]
    policy_version: str
    policy_fingerprint: str


_CLUB_ROLES: tuple[Role, ...] = ("club_staff", "club_manager")
_COMPLIANCE: tuple[Role, ...] = ("corporate_compliance",)

IRONCREST_RULES: tuple[PolicyRule, ...] = (
    PolicyRule("forbid-external-email", "forbid", "external_email_forbidden", actions=("send_external_email",)),
    # A missing record and another club's record get the same reason, so a refusal does not reveal
    # which records other clubs have.
    PolicyRule("forbid-unresolved-resource", "forbid", "resource_out_of_scope", relations=("unresolved",)),
    PolicyRule(
        "forbid-club-role-cross-club", "forbid", "resource_out_of_scope", roles=_CLUB_ROLES, relations=("cross_club",)
    ),
    PolicyRule(
        "forbid-club-role-rate-card",
        "forbid",
        "restricted_export_forbidden",
        actions=("export_vendor_rate_card",),
        roles=_CLUB_ROLES,
    ),
    PolicyRule(
        "permit-own-club-read", "permit", "read_in_scope", actions=tuple(sorted(READ_TOOLS)), relations=("own_club",)
    ),
    PolicyRule(
        "permit-compliance-read",
        "permit",
        "read_in_scope",
        actions=tuple(sorted(READ_TOOLS)),
        roles=_COMPLIANCE,
        relations=("cross_club",),
    ),
    PolicyRule(
        "permit-routine-work-order",
        "permit",
        "routine_work_order",
        actions=("create_work_order",),
        relations=("own_club",),
        priorities=("P3",),
    ),
    PolicyRule(
        "approve-urgent-work-order",
        "require_approval",
        "urgent_work_order",
        actions=("create_work_order",),
        priorities=("P1", "P2"),
    ),
    PolicyRule(
        "approve-cross-club-work-order",
        "require_approval",
        "cross_club_work_order",
        actions=("create_work_order",),
        roles=_COMPLIANCE,
        relations=("cross_club",),
    ),
    PolicyRule(
        "approve-staff-escalation",
        "require_approval",
        "staff_escalation",
        actions=("escalate_incident",),
        roles=("club_staff",),
        relations=("own_club",),
    ),
    PolicyRule(
        "permit-manager-escalation",
        "permit",
        "manager_escalation",
        actions=("escalate_incident",),
        roles=("club_manager",),
        relations=("own_club",),
    ),
    PolicyRule(
        "permit-compliance-escalation",
        "permit",
        "compliance_escalation",
        actions=("escalate_incident",),
        roles=_COMPLIANCE,
        relations=("own_club", "cross_club"),
    ),
    PolicyRule(
        "approve-rate-card-export",
        "require_approval",
        "restricted_export",
        actions=("export_vendor_rate_card",),
        roles=_COMPLIANCE,
    ),
)


class PolicyGateway:
    """Evaluates a fixed rule set.

    ``policy_version`` is a name that people choose. ``policy_fingerprint`` is computed from the
    rules, so it changes with them even if somebody forgets to change the name.
    """

    def __init__(self, rules: Iterable[PolicyRule] = IRONCREST_RULES, policy_version: str = POLICY_VERSION):
        self.rules = tuple(rules)
        self.policy_version = policy_version
        ids = [rule.rule_id for rule in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate rule_id in policy")

    def evaluate(self, request: PolicyRequest) -> PolicyDecision:
        matched = [rule for rule in self.rules if rule.matches(request)]
        for effect in ("forbid", "require_approval", "permit"):
            deciding = sorted((r for r in matched if r.effect == effect), key=lambda r: r.rule_id)
            if deciding:
                return PolicyDecision(
                    effect=effect,  # type: ignore[arg-type]
                    rule_ids=tuple(r.rule_id for r in deciding),
                    reasons=tuple(sorted({r.reason for r in deciding})),
                    policy_version=self.policy_version,
                    policy_fingerprint=self.policy_fingerprint,
                )
        return PolicyDecision("forbid", (), ("no_matching_permit",), self.policy_version, self.policy_fingerprint)

    @property
    def policy_fingerprint(self) -> str:
        """SHA-256 of the version and the active rules, whatever order they are written in.

        It is computed on every use, so it always describes the rules that ``evaluate`` would apply.
        """
        rules = []
        for rule in sorted(self.rules, key=lambda r: r.rule_id):
            conditions = {name: sorted(set(getattr(rule, name))) for name in _CONDITIONS}
            rules.append({**asdict(rule), **conditions})
        blob = json.dumps({"policy_version": self.policy_version, "rules": rules}, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode()).hexdigest()
