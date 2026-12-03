"""Policy gateway: the full decision table, forbid precedence, and default deny."""

from __future__ import annotations

import itertools
import random

import pytest

from contracts.models import CLUB_IDS, ROLES, Principal, ToolCallRequest
from policy_guard import (
    GATEWAY_ALLOWLIST,
    IRONCREST_RULES,
    POLICY_VERSION,
    ROLE_ALLOWLIST,
    TOOL_SCHEMAS,
    PolicyGateway,
    PolicyRequest,
    PolicyRule,
    ToolRouter,
)

STAFF, MANAGER, COMPLIANCE = "club_staff", "club_manager", "corporate_compliance"
OWN, OTHER = "downtown", "westside"
PERMIT, ASK, FORBID = "permit", "require_approval", "forbid"


def decide(role, action, club=OWN, priority=None, gateway=None):
    request = PolicyRequest("agent:triage-bot", Principal(role=role, club_id=OWN), action, club, priority)
    return (gateway or PolicyGateway()).evaluate(request)


@pytest.mark.parametrize(
    ("action", "priority", "role", "own", "other"),
    [
        ("search_sops", None, STAFF, PERMIT, FORBID),
        ("search_sops", None, MANAGER, PERMIT, FORBID),
        ("search_sops", None, COMPLIANCE, PERMIT, PERMIT),
        ("get_incident", None, STAFF, PERMIT, FORBID),
        ("get_incident", None, MANAGER, PERMIT, FORBID),
        ("get_incident", None, COMPLIANCE, PERMIT, PERMIT),
        ("create_work_order", "P3", STAFF, PERMIT, FORBID),
        ("create_work_order", "P3", MANAGER, PERMIT, FORBID),
        ("create_work_order", "P3", COMPLIANCE, PERMIT, ASK),
        ("create_work_order", "P2", STAFF, ASK, FORBID),
        ("create_work_order", "P2", MANAGER, ASK, FORBID),
        ("create_work_order", "P2", COMPLIANCE, ASK, ASK),
        ("create_work_order", "P1", STAFF, ASK, FORBID),
        ("create_work_order", "P1", MANAGER, ASK, FORBID),
        ("create_work_order", "P1", COMPLIANCE, ASK, ASK),
        ("escalate_incident", None, STAFF, ASK, FORBID),
        ("escalate_incident", None, MANAGER, PERMIT, FORBID),
        ("escalate_incident", None, COMPLIANCE, PERMIT, PERMIT),
        ("export_vendor_rate_card", None, STAFF, FORBID, FORBID),
        ("export_vendor_rate_card", None, MANAGER, FORBID, FORBID),
        ("export_vendor_rate_card", None, COMPLIANCE, ASK, ASK),
        ("send_external_email", None, STAFF, FORBID, FORBID),
        ("send_external_email", None, MANAGER, FORBID, FORBID),
        ("send_external_email", None, COMPLIANCE, FORBID, FORBID),
    ],
)
def test_decision_table(action, priority, role, own, other):
    assert decide(role, action, OWN, priority).effect == own
    assert decide(role, action, OTHER, priority).effect == other
    assert decide(role, action, None, priority).effect == FORBID  # missing or contradictory record


def test_decision_is_structured():
    decision = decide(STAFF, "create_work_order", priority="P1")
    assert decision.rule_ids == ("approve-urgent-work-order",)
    assert decision.reasons == ("urgent_work_order",)
    assert decision.policy_version == POLICY_VERSION == "ironcrest-control-v1"


def test_no_match_is_forbidden():
    for decision in (decide(COMPLIANCE, "some_future_tool"), decide(STAFF, "create_work_order", priority="P9")):
        assert (decision.effect, decision.rule_ids, decision.reasons) == (FORBID, (), ("no_matching_permit",))
    assert decide(STAFF, "search_sops", gateway=PolicyGateway(rules=())).effect == FORBID


def test_forbid_then_approval_then_permit_whatever_the_order():
    rules = [PolicyRule("a", PERMIT, "a"), PolicyRule("b", ASK, "b"), PolicyRule("c", FORBID, "c")]
    for order in itertools.permutations(rules):
        assert decide(STAFF, "search_sops", gateway=PolicyGateway(order)).rule_ids == ("c",)
    for order in itertools.permutations(rules[:2]):
        assert decide(STAFF, "search_sops", gateway=PolicyGateway(order)).effect == ASK


def test_permits_cannot_open_external_email():
    wide_open = (PolicyRule("x-permit", PERMIT, "x"), *IRONCREST_RULES, PolicyRule("y-ask", ASK, "y"))
    assert decide(COMPLIANCE, "send_external_email", gateway=PolicyGateway(wide_open)).effect == FORBID


def test_shipped_rules_do_not_depend_on_order():
    cases = list(itertools.product(ROLES, TOOL_SCHEMAS, (*CLUB_IDS, None), (None, "P1", "P2", "P3")))
    expected = [decide(*case) for case in cases]
    rules = list(IRONCREST_RULES)
    for seed in range(5):
        random.Random(seed).shuffle(rules)
        gateway = PolicyGateway(rules)
        assert [decide(*case, gateway=gateway) for case in cases] == expected
        assert gateway.fingerprint() == PolicyGateway().fingerprint()


def test_rules_are_pinned_to_the_policy_version():
    # Approvals are bound to the version, so a rule change that keeps it would honour approvals
    # given under the old rules. If this fails, raise POLICY_VERSION and then update the hash.
    assert (POLICY_VERSION, PolicyGateway().fingerprint()) == ("ironcrest-control-v1", "72cdba9251642674fae92ea4446b8dca6547db45be84afb21a1ac31834b0c517")


def test_duplicate_rule_ids_are_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        PolicyGateway((PolicyRule("a", PERMIT, "a"), PolicyRule("a", FORBID, "b")))


def test_tools_outside_the_gateway_allowlist_are_forbidden_anyway():
    for role, tool, club in itertools.product(ROLES, TOOL_SCHEMAS, CLUB_IDS):
        if tool not in GATEWAY_ALLOWLIST[role]:
            assert decide(role, tool, club, "P3").effect == FORBID


def test_router_default_allowlist_is_unchanged():
    call = ToolCallRequest(
        tool_name="escalate_incident", arguments={"incident_id": "INC-1002", "reason": "x"}, role=STAFF
    )
    staff = Principal(role=STAFF, club_id=OWN)
    assert "escalate_incident" not in ROLE_ALLOWLIST[STAFF]
    assert ToolRouter({}).validate(staff, call)[1].error_code == "tool_not_allowed_for_role"
    assert ToolRouter({}, GATEWAY_ALLOWLIST).validate(staff, call)[1] is None
