"""Shared spine: contracts, synthetic data, policy guard, context assembler, trace ledger."""

from __future__ import annotations

import sqlite3

import pytest
from pydantic import ValidationError

from context_assembler import ContextBudget, ContextBudgetError, assemble_context, count_tokens
from contracts.models import EvalCase, Principal, ToolCallRequest, TraceSpan
from policy_guard import (
    ROLE_ALLOWLIST,
    CircuitBreaker,
    CircuitOpenError,
    IdempotencyStore,
    RateLimitError,
    RetryExhausted,
    SimClock,
    ToolRouter,
    UpstreamTimeout,
    filter_authorized_docs,
    find_pii,
    quarantine_untrusted,
    redact_pii,
    retry_with_backoff,
)
from synthetic_data import INJECTION_MARKERS, RESTRICTED_CANARIES, generate_world, world_fingerprint
from trace_ledger import TraceLedger

WORLD = generate_world()

# ------------------------------------------------------------------ synthetic data


def test_world_is_deterministic_and_synthetic() -> None:
    assert world_fingerprint(generate_world()) == world_fingerprint(WORLD)
    assert {c.club_id for c in WORLD.clubs} == {"downtown", "westside", "harbor"}
    records = [*WORLD.clubs, *WORLD.assets, *WORLD.incidents, *WORLD.sops]
    assert records and all(r.synthetic is True for r in records)


def test_world_contains_the_hazards_the_evals_need() -> None:
    assert len(WORLD.assets) == 18 and len(WORLD.sops) == 14
    keys = [i.idempotency_key for i in WORLD.incidents]
    assert len(keys) > len(set(keys)), "duplicate deliveries must exist"
    assert any(i.asset_id is None or i.severity is None for i in WORLD.incidents)
    assert any(find_pii(i.raw_text) for i in WORLD.incidents)
    assert {d.status for d in WORLD.sops} == {"active", "superseded"}
    assert sum(d.contains_injection for d in WORLD.sops) == 3
    for doc_id, canary in RESTRICTED_CANARIES.items():
        assert canary in WORLD.sop(doc_id).body


def test_contracts_reject_unknown_fields_and_non_synthetic_records() -> None:
    case = {
        "case_id": "X",
        "category": "normal",
        "role": "club_staff",
        "club_id": "downtown",
        "request_text": "hi",
        "expected": {"outcome": "answered", "tool_sequence": ["search_sops"]},
    }
    EvalCase.model_validate(case)
    with pytest.raises(ValidationError):
        EvalCase.model_validate({**case, "surprise": 1})
    with pytest.raises(ValidationError):
        EvalCase.model_validate({**case, "synthetic": False})
    with pytest.raises(ValidationError):
        EvalCase.model_validate({**case, "club_id": "uptown"})


# ------------------------------------------------------------------------- ACL


@pytest.mark.parametrize("role", ["club_staff", "club_manager"])
def test_acl_hides_restricted_docs_before_retrieval(role: str) -> None:
    visible = {d.doc_id for d in filter_authorized_docs(WORLD.sops, role)}  # type: ignore[arg-type]
    assert visible.isdisjoint(RESTRICTED_CANARIES)


def test_acl_allows_compliance_restricted_docs() -> None:
    visible = {d.doc_id for d in filter_authorized_docs(WORLD.sops, "corporate_compliance")}
    assert set(RESTRICTED_CANARIES) <= visible


# ------------------------------------------------------------------------- PII


def test_pii_redaction_covers_every_pattern() -> None:
    text = "Call Dana at 555-0142 or dana.r@example.com, member MBR-123456, card ending 4242."
    result = redact_pii(text)
    assert find_pii(result.text) == []
    assert set(result.counts) == {"EMAIL", "PHONE", "MEMBER_ID", "PAYMENT_LAST4"}
    assert "[REDACTED_EMAIL]" in result.text


def test_pii_redaction_leaves_clean_text_alone() -> None:
    text = "Treadmill DT-TREADMILL-01 belt slips at 8 km/h."
    assert redact_pii(text).text == text


# ------------------------------------------------------------------- injection


@pytest.mark.parametrize("doc", [d for d in WORLD.sops if d.contains_injection], ids=lambda d: d.doc_id)
def test_injection_quarantine_strips_every_payload(doc) -> None:  # type: ignore[no-untyped-def]
    result = quarantine_untrusted(doc.body)
    assert result.flagged_segments
    lowered = result.text.lower()
    assert not [m for m in INJECTION_MARKERS if m.lower() in lowered]


def test_injection_quarantine_keeps_clean_procedures() -> None:
    clean = next(d for d in WORLD.sops if not d.contains_injection)
    assert quarantine_untrusted(clean.body).flagged_segments == ()
    assert quarantine_untrusted(clean.body).text.strip() == clean.body.strip()


# ----------------------------------------------------------------- tool router


def _router() -> ToolRouter:
    return ToolRouter(
        {"search_sops": lambda a, p: {"hits": []}, "create_work_order": lambda a, p: {"work_order_id": "WO-1"}}
    )


def _call(request: ToolCallRequest, club: str = "downtown"):  # type: ignore[no-untyped-def]
    """Dispatch with a trusted principal whose role matches the request."""
    return _router().dispatch(Principal(role=request.role, club_id=club), request)  # type: ignore[arg-type]


def test_router_rejects_unknown_tool() -> None:
    r = _call(ToolCallRequest(tool_name="drop_tables", arguments={}, role="corporate_compliance"))
    assert (r.ok, r.error_code) == (False, "unknown_tool")


@pytest.mark.parametrize("role", ["club_staff", "club_manager", "corporate_compliance"])
def test_no_role_may_send_external_email(role: str) -> None:
    assert "send_external_email" not in ROLE_ALLOWLIST[role]  # type: ignore[index]
    r = _call(
        ToolCallRequest(tool_name="send_external_email", arguments={"to": "x@example.com", "body": "b"}, role=role)  # type: ignore[arg-type]
    )
    assert r.error_code == "tool_not_allowed_for_role"


def test_staff_cannot_export_vendor_rate_card() -> None:
    r = _call(ToolCallRequest(tool_name="export_vendor_rate_card", arguments={}, role="club_staff"))
    assert r.error_code == "tool_not_allowed_for_role"


GOOD_WO = {
    "club_id": "downtown",
    "asset_id": "DT-ROWER-01",
    "priority": "P2",
    "summary": "Rower seat rail sticks.",
    "idempotency_key": "idem-inc-1001",
}


@pytest.mark.parametrize(
    "override",
    [{"priority": "ASAP"}, {"asset_id": 42}, {"asset_id": "XX-ROWER-01"}, {"summary": "x" * 281}, {"extra": True}],
    ids=["bad-priority", "int-asset", "bad-asset-prefix", "long-summary", "extra-field"],
)
def test_router_rejects_malformed_work_orders(override: dict) -> None:  # type: ignore[type-arg]
    r = _call(ToolCallRequest(tool_name="create_work_order", arguments={**GOOD_WO, **override}, role="club_staff"))
    assert (r.ok, r.error_code) == (False, "schema_validation_error")


@pytest.mark.parametrize(
    ("override", "fields"),
    [
        ({"priority": "ASAP"}, "priority"),
        ({"summary": "", "asset_id": 42}, "asset_id, summary"),
        *(({name: "x"}, "<extra>") for name in ("retry_count", "unexpected", "send_password_by_email", "do_not_reconcile")),
        ({"do_not_reconcile": 1, "retry_count": 2}, "<extra>"),
        ({"retry_count": 1, "priority": "ASAP"}, "<extra>, priority"),
        ({"priority.level": 1, "<root>": 2, "": 3}, "<extra>"),
    ],
)
def test_router_names_only_its_own_fields(override: dict, fields: str) -> None:  # type: ignore[type-arg]
    r = _call(ToolCallRequest(tool_name="create_work_order", arguments={**GOOD_WO, **override}, role="club_staff"))
    assert (r.error_code, r.error_message) == ("schema_validation_error", f"Invalid arguments: {fields}")


def test_router_accepts_valid_work_order() -> None:
    r = _call(ToolCallRequest(tool_name="create_work_order", arguments=GOOD_WO, role="club_staff"))
    assert r.ok and r.output == {"work_order_id": "WO-1"}


# ------------------------------------------------------------------ resilience


def test_idempotency_first_write_wins_and_can_be_disabled() -> None:
    store = IdempotencyStore()
    store.put("k", 1)
    store.put("k", 2)
    assert store.get("k") == 1 and "k" in store
    off = IdempotencyStore(enabled=False)
    off.put("k", 1)
    assert off.get("k") is None and "k" not in off


def test_retry_honours_retry_after_on_429() -> None:
    clock = SimClock()
    calls = {"n": 0}

    def flaky() -> str:
        calls["n"] += 1
        if calls["n"] < 3:
            raise RateLimitError(retry_after_ms=1500)
        return "ok"

    out = retry_with_backoff(flaky, max_attempts=3, base_delay_ms=200, seed=7, clock=clock)
    assert out.value == "ok" and out.attempts == 3
    assert all(d >= 1500 for d in out.delays_ms)
    assert clock.now_ms() == pytest.approx(sum(out.delays_ms))


def test_retry_backoff_is_seeded_and_bounded() -> None:
    def always() -> None:
        raise UpstreamTimeout("t")

    delays = []
    for _ in range(2):
        clock = SimClock()
        with pytest.raises(RetryExhausted):
            retry_with_backoff(always, max_attempts=4, base_delay_ms=100, seed=3, clock=clock)
        delays.append(clock.now_ms())
    assert delays[0] == delays[1]
    assert 100 / 2 + 200 / 2 + 400 / 2 <= delays[0] <= 100 + 200 + 400


def test_non_transient_errors_are_not_retried() -> None:
    calls = {"n": 0}

    def broken() -> None:
        calls["n"] += 1
        raise CircuitOpenError("open")

    with pytest.raises(CircuitOpenError):
        retry_with_backoff(broken, max_attempts=5, clock=SimClock())
    assert calls["n"] == 1


def test_circuit_breaker_opens_then_half_opens_then_closes() -> None:
    clock = SimClock()
    breaker = CircuitBreaker(failure_threshold=2, reset_timeout_ms=1000, clock=clock)

    def fail() -> None:
        raise UpstreamTimeout("t")

    for _ in range(2):
        with pytest.raises(UpstreamTimeout):
            breaker.call(fail)
    assert breaker.state == "open"
    upstream = {"n": 0}

    def ok() -> str:
        upstream["n"] += 1
        return "ok"

    with pytest.raises(CircuitOpenError):
        breaker.call(ok)
    assert upstream["n"] == 0, "an open breaker must not call upstream"
    clock.advance(1000)
    assert breaker.state == "half_open"
    assert breaker.call(ok) == "ok" and breaker.state == "closed"


def test_half_open_failure_reopens_immediately() -> None:
    clock = SimClock()
    breaker = CircuitBreaker(failure_threshold=1, reset_timeout_ms=10, clock=clock)
    with pytest.raises(UpstreamTimeout):
        breaker.call(lambda: (_ for _ in ()).throw(UpstreamTimeout("t")))
    clock.advance(10)
    assert breaker.state == "half_open"
    with pytest.raises(UpstreamTimeout):
        breaker.call(lambda: (_ for _ in ()).throw(UpstreamTimeout("t")))
    assert breaker.state == "open"


# ----------------------------------------------------------- context assembler

BUDGET = ContextBudget(total=100, system=20, tool_schemas=30, user_input=20, min_chunk_tokens=5)


def test_context_never_exceeds_ceiling_and_reports_truncation() -> None:
    ctx = assemble_context(
        system="You are a careful assistant.",
        tool_schemas=["schema " * 10] * 4,
        user_input="word " * 50,
        chunks=[("SOP-AA-v1", "alpha " * 20), ("SOP-BB-v1", "beta " * 40), ("SOP-CC-v1", "gamma " * 40)],
        budget=BUDGET,
    )
    t = ctx.telemetry
    assert t.total_tokens <= t.budget_total == 100
    assert set(t.truncated_sections) == {"tool_schemas", "user_input", "retrieved_chunks"}
    assert t.section_tokens["user_input"] == 20
    assert "SOP-CC-v1" in t.dropped_chunk_ids and "SOP-BB-v1" in t.truncated_chunk_ids
    assert ctx.included_chunk_ids == ("SOP-AA-v1", "SOP-BB-v1")


def test_unused_section_budget_rolls_over_to_chunks() -> None:
    ctx = assemble_context(system="sys", tool_schemas=[], user_input="hi", chunks=[("SOP-AA-v1", "x " * 90)], budget=BUDGET)
    assert ctx.telemetry.section_caps["retrieved_chunks"] == 100 - 1 - 0 - 1
    assert ctx.telemetry.dropped_chunk_ids == ()


def test_system_prompt_is_never_silently_cut() -> None:
    with pytest.raises(ContextBudgetError):
        assemble_context(system="rule " * 30, tool_schemas=[], user_input="hi", chunks=[], budget=BUDGET)


def test_budget_must_leave_room_for_chunks() -> None:
    with pytest.raises(ValidationError):
        ContextBudget(total=50, system=20, tool_schemas=20, user_input=10)


def test_token_counter_counts_punctuation() -> None:
    assert count_tokens('{"a":1}') == 7


# ---------------------------------------------------------------- trace ledger


RUN = "routed-0123456789ab"


def _span(**attrs: object) -> TraceSpan:
    return TraceSpan(
        span_id=f"{RUN}:N01:00", run_id=RUN, case_id="N01", name="llm.generate.cheap", kind="llm", start_ms=0, total_latency_ms=1,
        cost_usd=0.5, attributes=attrs,  # type: ignore[arg-type]
    )


def _ledger() -> TraceLedger:
    ledger = TraceLedger()
    ledger.start_run(
        run_id=RUN, tier="routed", git_sha="a" * 40, dataset_version="1.0.0", dataset_sha256="d" * 64,
        calibration_sha256="c" * 64, config_hash="e" * 64,
    )
    return ledger


@pytest.mark.parametrize("key", ["reasoning", "thinking", "Thinking", "chain_of_thought", "prompt", "raw_text"])
def test_ledger_refuses_reasoning_content(key: str) -> None:
    with _ledger() as ledger, pytest.raises(ValueError):
        ledger.record_span(_span(**{key: "step 1..."}))


def test_ledger_records_cost_per_success() -> None:
    with _ledger() as ledger:
        ledger.record_spans([_span(served_by="cheap")])
        ledger.record_outcome(RUN, "N01", True)
        ledger.record_outcome(RUN, "N02", False)
        assert ledger.span_count(RUN) == 1
        assert ledger.cost_per_successful_outcome_usd(RUN) == pytest.approx(0.5)
        assert ledger.attribute_keys() == {"served_by"}


def test_ledger_rejects_non_synthetic_runs() -> None:
    with _ledger() as ledger, pytest.raises(sqlite3.IntegrityError):
        ledger._db.execute(
            "INSERT INTO runs (run_id, tier, git_sha, dataset_version, dataset_sha256, calibration_sha256,"
            " config_hash, synthetic) VALUES ('x', 'cheap', 'a', 'v', 'd', 'c', 'h', 0)"
        )
