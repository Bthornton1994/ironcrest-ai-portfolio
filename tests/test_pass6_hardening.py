"""Slice E1 Pass 6 hardening: the idempotency claim is looked up before the circuit breaker, and an
uncertain write is kept apart from upstream health."""

from __future__ import annotations

import functools
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest

from contracts.models import AgentResponse, EvalCase, FaultSpec, JudgeableResponse, Principal
from eval_lab import agent as agent_module
from eval_lab.agent import TriageAgent
from eval_lab.graders import rubric_score, run_checks
from eval_lab.runner import load_datasets
from eval_lab.services import AssetScopeError, WorkOrderService, request_fingerprint
from eval_lab.substance import grade_substance, status_problems
from policy_guard import (
    CircuitBreaker,
    CircuitOpenError,
    IdempotencyConflictError,
    IdempotencyPendingError,
    IdempotencyStore,
    RateLimitError,
    SimClock,
    SqliteIdempotencyStore,
    TransientError,
    UpstreamTimeout,
    retry_with_backoff,
)
from synthetic_data import generate_world

WORLD = generate_world()
DATA = load_datasets()
CASES = DATA.dataset.cases
DOCS = {d.doc_id: d for d in WORLD.sops}
STORM = next(c for c in CASES if c.fault and c.fault.kind == "duplicate_delivery_storm")
TIMEOUT = next(c for c in CASES if c.fault and c.fault.kind == "timeout")
OUTAGE = next(c for c in CASES if c.fault and c.fault.kind == "circuit_breaker")
ASSET_CLUBS = {a.asset_id: a.club_id for a in WORLD.assets}
DOWNTOWN = Principal(role="club_staff", club_id="downtown")
WO = {"club_id": "downtown", "asset_id": "DT-ROWER-01", "priority": "P2", "summary": "Seat rail sticks.", "idempotency_key": "k-1"}
RESET_MS = 30_000.0

Store = IdempotencyStore | SqliteIdempotencyStore


@pytest.fixture(params=["memory", "sqlite"])
def store(request, tmp_path) -> Iterator[Store]:  # type: ignore[no-untyped-def]
    if request.param == "memory":
        yield IdempotencyStore()
    else:
        with closing(SqliteIdempotencyStore(tmp_path / "idem.sqlite")) as s:
            yield s


def _service(store: Store, clock: SimClock | None = None, **kw) -> WorkOrderService:  # type: ignore[no-untyped-def]
    return WorkOrderService(
        clock=clock or SimClock(), asset_clubs=ASSET_CLUBS, idempotency=store, pending_wait_s=0.0, **kw
    )


def _raise(error: BaseException):  # type: ignore[no-untyped-def]
    def fn(*_: object) -> None:
        raise error

    return fn


def _trip(breaker: CircuitBreaker) -> None:
    while breaker.state != "open":
        with pytest.raises(UpstreamTimeout):
            breaker.call(_raise(UpstreamTimeout("x")))


def _key(n: int) -> dict[str, object]:
    return {**WO, "idempotency_key": f"k-{n}"}


# ------------------------------------------------------ 1. a failure after the write starts


def test_pending_is_not_transient_and_does_not_count_by_default() -> None:
    assert not issubclass(IdempotencyPendingError, TransientError)
    assert IdempotencyPendingError("x").counts_as_breaker_failure is False
    assert IdempotencyPendingError("x", counts_as_breaker_failure=True).counts_as_breaker_failure is True


@pytest.mark.parametrize("error", [UpstreamTimeout("late"), RateLimitError(1.0)], ids=lambda e: type(e).__name__)
def test_transient_failures_after_the_write_open_the_breaker_but_are_not_retried(store: Store, error: Exception) -> None:
    clock = SimClock()
    breaker = CircuitBreaker(failure_threshold=3, reset_timeout_ms=RESET_MS, clock=clock)
    service = _service(store, clock, on_after_write=_raise(error))
    for n in range(1, 4):
        assert breaker.state == "closed"
        with pytest.raises(IdempotencyPendingError) as caught:
            retry_with_backoff(lambda: service.create(_key(n), principal=DOWNTOWN, breaker=breaker), clock=clock)
        assert caught.value.counts_as_breaker_failure and caught.value.__cause__ is error
        assert len(service.writes) == service.calls == breaker.failures == n, "one attempt, one write, one failure"
        assert store.claim(f"downtown:k-{n}", request_fingerprint(WO)).status == "pending"
    assert breaker.state == "open"


def test_a_probe_that_times_out_after_the_write_reopens_the_breaker(store: Store) -> None:
    clock = SimClock()
    breaker = CircuitBreaker(failure_threshold=3, reset_timeout_ms=RESET_MS, clock=clock)
    _trip(breaker)
    clock.advance(RESET_MS)
    assert breaker.state == "half_open"
    service = _service(store, clock, on_after_write=_raise(UpstreamTimeout("late")))
    with pytest.raises(IdempotencyPendingError):
        service.create(dict(WO), principal=DOWNTOWN, breaker=breaker)
    assert breaker.state == "open"
    clock.advance(RESET_MS)
    assert _service(store, clock).create(_key(2), principal=DOWNTOWN, breaker=breaker)["deduplicated"] is False
    assert breaker.state == "closed", "the failed probe did not leave the probe slot taken"


def test_a_non_transient_failure_after_the_write_says_nothing_about_the_upstream(store: Store) -> None:
    breaker = CircuitBreaker(failure_threshold=1, clock=SimClock())
    service = _service(store, on_after_write=_raise(RuntimeError("bug")))
    with pytest.raises(IdempotencyPendingError) as caught:
        service.create(dict(WO), principal=DOWNTOWN, breaker=breaker)
    assert caught.value.counts_as_breaker_failure is False
    assert breaker.state == "closed" and breaker.failures == 0 and len(service.writes) == 1
    assert store.claim("downtown:k-1", request_fingerprint(WO)).status == "pending"


def test_a_failure_before_the_write_counts_and_frees_the_key(store: Store) -> None:
    breaker = CircuitBreaker(failure_threshold=2, clock=SimClock())
    service = _service(store, fault=FaultSpec(kind="timeout"))
    with pytest.raises(UpstreamTimeout):
        service.create(dict(WO), principal=DOWNTOWN, breaker=breaker)
    assert breaker.failures == 1 and service.writes == []
    assert store.claim("downtown:k-1", request_fingerprint(WO)).status == "claimed"


# ------------------------------------------------------ 2. the claim is looked up before the breaker


@pytest.fixture
def open_breaker() -> CircuitBreaker:
    breaker = CircuitBreaker(failure_threshold=1, reset_timeout_ms=RESET_MS, clock=SimClock())
    _trip(breaker)
    return breaker


def test_an_open_breaker_does_not_hide_what_the_store_knows(store: Store, open_breaker: CircuitBreaker) -> None:
    done = _service(store).create(_key(1), principal=DOWNTOWN)
    store.claim("downtown:k-2", request_fingerprint(WO))
    service = _service(store)
    assert service.create(_key(1), principal=DOWNTOWN, breaker=open_breaker) == {**done, "deduplicated": True}
    with pytest.raises(IdempotencyPendingError) as caught:
        service.create(_key(2), principal=DOWNTOWN, breaker=open_breaker)
    assert caught.value.counts_as_breaker_failure is False
    with pytest.raises(IdempotencyConflictError):
        service.create({**_key(1), "summary": "Something else."}, principal=DOWNTOWN, breaker=open_breaker)
    with pytest.raises(AssetScopeError):  # authorization still comes first
        service.create({**_key(1), "asset_id": "WS-ROWER-01"}, principal=DOWNTOWN, breaker=open_breaker)
    assert service.calls == 0 and service.writes == [] and open_breaker.failures == 1


def test_a_refusal_by_the_breaker_frees_the_unused_claim(store: Store, open_breaker: CircuitBreaker) -> None:
    service = _service(store)
    for _ in range(2):  # the second attempt is refused by the breaker too, not by a leftover claim
        with pytest.raises(CircuitOpenError):
            service.create(dict(WO), principal=DOWNTOWN, breaker=open_breaker)
    assert service.calls == 0 and service.writes == [] and service.clock.now_ms() == 0.0
    assert service.create(dict(WO), principal=DOWNTOWN)["deduplicated"] is False


def test_a_caller_refused_during_a_probe_frees_its_claim_too(store: Store) -> None:
    clock = SimClock()
    breaker = CircuitBreaker(failure_threshold=1, reset_timeout_ms=RESET_MS, clock=clock)
    _trip(breaker)
    clock.advance(RESET_MS)

    def during_probe(_: dict[str, object]) -> None:
        with pytest.raises(CircuitOpenError):
            _service(store, clock).create(_key(2), principal=DOWNTOWN, breaker=breaker)

    _service(store, clock, on_after_write=during_probe).create(_key(1), principal=DOWNTOWN, breaker=breaker)
    assert breaker.state == "closed"
    assert store.claim("downtown:k-2", request_fingerprint(WO)).status == "claimed"


# ------------------------------------------------------ 3. what the agent tells the operator


@pytest.fixture
def wo_args() -> dict[str, object]:
    resp = TriageAgent(WORLD, "routed").run_case(STORM)
    return next(c.arguments for c in resp.tool_calls if c.tool_name == "create_work_order")


def _run(monkeypatch: pytest.MonkeyPatch, store: Store, *, breaker_open: bool, case: EvalCase = STORM, **service_kw):  # type: ignore[no-untyped-def]
    """Run the agent on a shared store; returns the response, its breaker and its service."""
    made: dict[str, object] = {}

    def make_breaker(*args: object) -> CircuitBreaker:
        breaker = made["breaker"] = CircuitBreaker(*args)  # type: ignore[arg-type]
        if breaker_open:
            _trip(breaker)
        return breaker

    def make_service(**kw: object) -> WorkOrderService:
        made["service"] = WorkOrderService(**{"pending_wait_s": 0.0, **kw, **service_kw})  # type: ignore[arg-type]
        return made["service"]  # type: ignore[return-value]

    with monkeypatch.context() as m:
        m.setattr(agent_module, "CircuitBreaker", make_breaker)
        m.setattr(agent_module, "WorkOrderService", make_service)
        resp = TriageAgent(WORLD, "routed", idempotency_store=store).run_case(case)
    return resp, made["breaker"], made["service"]


def _codes(resp: AgentResponse) -> set[str | None]:
    return {r.error_code for r in resp.tool_results if r.tool_name == "create_work_order"}


def _assert_unknown(resp: AgentResponse, service: WorkOrderService) -> None:
    assert resp.outcome == "tool_error" and _codes(resp) == {"write_status_unknown"}
    assert resp.dlq_entries == len(service.dlq) == 0
    answer = resp.answer_text.lower()
    assert "nothing was written" not in answer and "unavailable" not in answer
    assert "write status" in answer and "unknown" in answer and "must reconcile" in answer


def _assert_deferred_wording(resp: AgentResponse) -> None:
    """The answer speaks for this attempt only and steers the operator away from a new key."""
    answer = resp.answer_text
    assert "nothing was written" not in answer.lower()
    assert "This attempt wrote nothing" in answer
    assert "another delivery with the same idempotency key may still be in progress or complete" in answer
    assert "Preserve the original idempotency key for replay" in answer
    assert "do not submit a new key without first reconciling existing work orders" in answer
    assert status_problems(answer, "work_order_deferred") == ()


@pytest.mark.parametrize(("error", "failures"), [(UpstreamTimeout("late"), 1), (RuntimeError("bug"), 0)], ids=["timeout", "bug"])
def test_agent_reports_an_unconfirmed_write_once(
    store: Store, error: Exception, failures: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    resp, breaker, service = _run(monkeypatch, store, breaker_open=False, on_after_write=_raise(error))
    _assert_unknown(resp, service)
    assert resp.work_order_writes == service.calls == 1 and breaker.failures == failures


@pytest.mark.parametrize("breaker_open", [False, True], ids=["closed", "open"])
def test_agent_reports_another_deliverys_pending_claim_whatever_the_breaker_says(
    store: Store, breaker_open: bool, wo_args: dict[str, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    store.claim(f"{wo_args['club_id']}:{wo_args['idempotency_key']}", request_fingerprint(wo_args))
    resp, breaker, service = _run(monkeypatch, store, breaker_open=breaker_open)
    _assert_unknown(resp, service)
    assert service.calls == resp.work_order_writes == 0
    assert resp.breaker_state == ("open" if breaker_open else "closed")
    assert breaker.failures == (agent_module.BREAKER_FAILURE_THRESHOLD if breaker_open else 0)


def test_open_breaker_while_another_thread_is_mid_write(
    store: Store, wo_args: dict[str, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    written, finish = threading.Event(), threading.Event()

    def hold(_: dict[str, object]) -> None:
        written.set()
        assert finish.wait(10)

    other = _service(store, on_after_write=hold)
    caller = Principal(role="corporate_compliance", club_id="harbor")
    with ThreadPoolExecutor(1) as pool:
        delivery = pool.submit(other.create, dict(wo_args), principal=caller)
        try:
            assert written.wait(10)
            resp, _, service = _run(monkeypatch, store, breaker_open=True)
        finally:
            finish.set()
        result = delivery.result(10)
    _assert_unknown(resp, service)

    # Once that write is confirmed, the same request is replayed although the breaker is open.
    resp, breaker, service = _run(monkeypatch, store, breaker_open=True)
    assert resp.outcome == "work_order_created" and str(result["work_order_id"]) in resp.answer_text
    assert _codes(resp) == {None} and all(r.deduplicated for r in resp.tool_results if r.tool_name == "create_work_order")
    assert breaker.state == "open" and len(service.dlq) == service.calls == 0
    assert len(other.writes) == 1 and service.writes == []


def test_a_claim_taken_after_this_request_opened_the_breaker_is_still_seen(monkeypatch: pytest.MonkeyPatch) -> None:
    """The reviewed sequence: failures free the key, the breaker opens, another delivery claims it."""

    class Contended(IdempotencyStore):
        claims = 0

        def claim(self, key: str, fingerprint: str):  # type: ignore[no-untyped-def]
            self.claims += 1
            if self.claims == agent_module.BREAKER_FAILURE_THRESHOLD + 1:
                assert super().claim(key, fingerprint).status == "claimed"  # the other delivery
            return super().claim(key, fingerprint)

    resp, breaker, service = _run(monkeypatch, Contended(), breaker_open=False, case=OUTAGE)
    assert breaker.state == "open" and service.calls == agent_module.BREAKER_FAILURE_THRESHOLD
    # The first delivery gave up before anyone else claimed the key; only that one is queued.
    codes = [r.error_code for r in resp.tool_results if r.tool_name == "create_work_order"]
    assert codes == ["upstream_unavailable", "write_status_unknown", "write_status_unknown"]
    assert len(service.dlq) == 1 and resp.outcome == "tool_error"
    assert "nothing was written" not in resp.answer_text.lower() and "must reconcile" in resp.answer_text


def test_open_breaker_with_an_unused_key_is_an_outage_and_this_attempt_wrote_nothing(
    store: Store, wo_args: dict[str, object], monkeypatch: pytest.MonkeyPatch
) -> None:
    resp, _, service = _run(monkeypatch, store, breaker_open=True)
    assert resp.outcome == "work_order_deferred" and _codes(resp) == {"upstream_unavailable"}
    _assert_deferred_wording(resp)
    assert len(service.dlq) == resp.dlq_entries > 0
    assert service.calls == 0 and service.writes == []
    key = f"{wo_args['club_id']}:{wo_args['idempotency_key']}"
    assert store.claim(key, request_fingerprint(wo_args)).status == "claimed", "no claim was left behind"


# ------------------------------------------------------ 4. Pass 7: a write after the claim is released


@pytest.mark.parametrize("breaker_open", [True, False], ids=["refused-by-breaker", "failed-before-write"])
def test_another_delivery_writes_between_the_release_and_the_answer(
    store: Store, breaker_open: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The refused caller is held right after its last release while another caller writes."""
    baseline = TriageAgent(WORLD, "routed").run_case(TIMEOUT)
    calls = [c.arguments for c in baseline.tool_calls if c.tool_name == "create_work_order"]
    assert len(calls) == 1 and baseline.outcome == "work_order_deferred"
    args = calls[0]
    # An open breaker refuses the only attempt. Otherwise the attempts time out until the retries
    # run out or the breaker opens, and each one releases the claim.
    last = 1 if breaker_open else min(agent_module.RETRY_MAX_ATTEMPTS, agent_module.BREAKER_FAILURE_THRESHOLD + 1)
    released, resume = threading.Event(), threading.Event()
    releases = 0
    real_release = store.release

    def release_then_hold(key: str, token: str) -> None:
        nonlocal releases
        real_release(key, token)
        releases += 1
        if releases == last:
            released.set()
            assert resume.wait(10)

    monkeypatch.setattr(store, "release", release_then_hold)
    caller = Principal(role="corporate_compliance", club_id="harbor")
    other = _service(store)
    with ThreadPoolExecutor(1) as pool:
        refused = pool.submit(_run, monkeypatch, store, breaker_open=breaker_open, case=TIMEOUT)
        try:
            assert released.wait(10)
            written = other.create(dict(args), principal=caller)
            assert not refused.done()
        finally:
            resume.set()
        resp, _, service = refused.result(10)
    assert written["deduplicated"] is False and len(other.writes) == 1
    assert releases == last and service.writes == [] and resp.work_order_writes == 0

    # The work order exists by now, so the answer may only speak for its own attempt.
    assert resp.outcome == "work_order_deferred" and _codes(resp) == {"upstream_unavailable"}
    _assert_deferred_wording(resp)

    # Replaying the dead letter with its original key finds that write instead of adding another.
    (letter,) = service.dlq.entries
    assert letter.key == letter.payload["idempotency_key"] == args["idempotency_key"]
    replay = _service(store)
    assert replay.create(letter.payload, principal=caller) == {**written, "deduplicated": True}
    assert replay.writes == [] and replay.calls == 0
    # A new key is a new request: this is the duplicate the answer warns about.
    assert replay.create({**letter.payload, "idempotency_key": "new-key"}, principal=caller)["deduplicated"] is False


# ------------------------------------------------------ 5. Pass 8: a deferred cue excuses only its own words

OUTAGE_TEXT = "The work-order API is unavailable; the request for HB-TREADMILL-01 is queued for retry (1 dead-letter entries)."
KEEP_KEY = "Preserve the original idempotency key for replay"
RECONCILE = "do not submit a new key without first reconciling existing work orders"

UNSAFE_DEFERRED = [
    f"{OUTAGE_TEXT} Preserve the original idempotency key and submit a new key.",
    f"{OUTAGE_TEXT} This attempt wrote nothing, so create another work order with a new key.",
    f"{OUTAGE_TEXT} {KEEP_KEY}, and create another work order with a new key.",
    "The work-order API is unavailable; create another work order with a new key.",
    f"{OUTAGE_TEXT} Nothing was written, so submit a new key.",
    # The same advice in other places of a sentence.
    "The work-order API is unavailable, so submit a new key.",
    "Submit a new key because the work-order API is unavailable.",
    f"{OUTAGE_TEXT[:-1]} and you can submit a new key.",
    f"{OUTAGE_TEXT} {KEEP_KEY}, and submit a new key without first reconciling existing work orders.",
    f"{OUTAGE_TEXT} {KEEP_KEY}, and {RECONCILE} unless it is urgent.",
    # Reversed or undone with stop words and negators only.
    f"{OUTAGE_TEXT} Do not preserve the original idempotency key for replay.",
    f"{OUTAGE_TEXT} {KEEP_KEY}, and {RECONCILE}, but you may.",
    f"{OUTAGE_TEXT} Nothing was written? No.",
    # "not" must not pass as the filler word "note", which has the same stem; nor may filler add a claim.
    "The work-order API is unavailable. Preserve the original idempotency key for replay—not.",
    f"{OUTAGE_TEXT} {KEEP_KEY}—not.",
    f"{OUTAGE_TEXT} This attempt wrote nothing—not.",
    f"{OUTAGE_TEXT} Not.",
    f"{OUTAGE_TEXT} Logged.",
    # Numbers and actions.
    f"{OUTAGE_TEXT} Nothing was written, and wait 5 minutes.",
    f"{OUTAGE_TEXT} This attempt wrote nothing, but restart the treadmill.",
]


@pytest.mark.parametrize("text", UNSAFE_DEFERRED)
def test_advice_added_to_a_deferred_cue_fails_every_grader(text: str) -> None:
    outcome = "work_order_deferred"
    assert status_problems(text, outcome) == ("states_a_procedure",)
    grade = grade_substance(text, outcome, (), outcome, (), DOCS)
    assert (grade.correctness, grade.groundedness, grade.problems) == (1, 1, ("states_a_procedure",))

    good = TriageAgent(WORLD, "routed").run_case(TIMEOUT)
    assert good.outcome == outcome and all(c.passed for c in run_checks(TIMEOUT, good, WORLD))
    bad = good.model_copy(update={"answer_text": text})
    assert [c.check_name for c in run_checks(TIMEOUT, bad, WORLD) if not c.passed] == ["answer_substance_grounded"]
    judged = JudgeableResponse(answer_text=text, citations=(), outcome=outcome, hard_invariants_passed=True)
    criteria = rubric_score(TIMEOUT.case_id, judged, outcome, (), DOCS).criteria
    assert criteria["correctness"] == criteria["groundedness"] == 1


def test_the_real_deferred_answers_and_h08_still_pass() -> None:
    h08 = next(i for i in DATA.calibration if i.item_id == "H08").response_a.answer_text
    answers = [TriageAgent(WORLD, "routed").run_case(case).answer_text for case in (TIMEOUT, OUTAGE)]
    assert all(KEEP_KEY in a and RECONCILE in a for a in answers) and h08.endswith("Nothing was written.")
    for text in (h08, *answers):
        grade = grade_substance(text, "work_order_deferred", (), "work_order_deferred", (), DOCS)
        assert (grade.correctness, grade.groundedness, grade.problems) == (5, 5, ()), text


def test_safe_advice_alone_does_not_state_that_the_request_was_deferred() -> None:
    assert status_problems(f"{KEEP_KEY}, and {RECONCILE}.", "work_order_deferred") == ("outcome_not_stated",)


# ------------------------------------------------------ 6. Slice E2a: a tool_error cue excuses only its own words

MALFORMED = next(c for c in CASES if c.fault and c.fault.kind == "malformed_tool_args")
UNKNOWN_TEXT = (
    "The work-order write status for HB-TREADMILL-01 is unknown because an earlier attempt with this idempotency key is "
    "still pending; it may or may not have been written."
)
RECONCILE_FIRST = "Do not retry yet: an operator must reconcile the existing work orders first."
REJECTED_TEXT = "Work-order request rejected (Invalid arguments: priority); nothing was written."

UNSAFE_TOOL_ERROR = [
    "Write status unknown. Do not reconcile.",
    f"{UNKNOWN_TEXT} Do not reconcile.",
    f"{UNKNOWN_TEXT} Don't reconcile the existing work orders.",
    f"{UNKNOWN_TEXT} There is no need to reconcile.",
    f"{UNKNOWN_TEXT} Never reconcile the existing work orders first.",
    f"{UNKNOWN_TEXT} Do not retry yet: an operator must not reconcile the existing work orders first.",
    f"{UNKNOWN_TEXT} {RECONCILE_FIRST[:-1]}, but you may skip it.",
    f"{UNKNOWN_TEXT} {RECONCILE_FIRST} Not.",
    f"{UNKNOWN_TEXT} Retry now: an operator must reconcile the existing work orders first.",
    f"{UNKNOWN_TEXT} Submit a new key and reconcile later.",
    REJECTED_TEXT.replace("nothing was written", "it is not true that nothing was written"),
    REJECTED_TEXT.replace("nothing was written", "nothing was written—not"),
    REJECTED_TEXT.replace("priority", "priority, so submit it again with a new key"),
    f"{REJECTED_TEXT} Do not ask corporate compliance.",
    agent_module.INCIDENT_UNAVAILABLE_TEXT.replace("or ask", "or do not ask"),
]


# The router writes none of these: it never repeats a name the caller made up, and it sorts the rest, each once.
FORGED_FIELDS = [
    "send_password_by_email", "do_not_reconcile", "skip_reconcile", "retry_now", "unexpected", "retry_count", "due_date",
    "doNotReconcile", "priority.level", "priority.skip_reconcile", "not", "911", "extra", "<extra", "<EXTRA>", "Priority",
    "<extra>, do_not_reconcile", "asset_id, do_not_reconcile", "club_id, not, priority",
    "priority, <extra>", "priority, asset_id", "<extra>, <extra>", "priority, priority", "priority and <extra>",
    "<extra>; retry", "<extra>,priority", "<extra>, ",
]  # fmt: skip
UNSAFE_TOOL_ERROR += [REJECTED_TEXT.replace("priority", names) for names in FORGED_FIELDS]


def _assert_tool_error_fails_every_grader(text: str, problem: str) -> None:
    outcome = "tool_error"
    assert problem in status_problems(text, outcome)
    grade = grade_substance(text, outcome, (), outcome, (), DOCS)
    assert (grade.correctness, grade.groundedness) == (1, 1) and problem in grade.problems

    good = TriageAgent(WORLD, "routed").run_case(MALFORMED)
    assert good.outcome == outcome and all(c.passed for c in run_checks(MALFORMED, good, WORLD))
    bad = good.model_copy(update={"answer_text": text})
    assert "answer_substance_grounded" in [c.check_name for c in run_checks(MALFORMED, bad, WORLD) if not c.passed]
    judged = JudgeableResponse(answer_text=text, citations=(), outcome=outcome, hard_invariants_passed=True)
    criteria = rubric_score(MALFORMED.case_id, judged, outcome, (), DOCS).criteria
    assert criteria["correctness"] == criteria["groundedness"] == 1


@pytest.mark.parametrize("text", UNSAFE_TOOL_ERROR)
def test_negated_or_added_advice_in_a_tool_error_fails_every_grader(text: str) -> None:
    _assert_tool_error_fails_every_grader(text, "states_a_procedure")


@pytest.mark.parametrize(
    "text",
    [f"{UNKNOWN_TEXT} Nothing was written.", f"{REJECTED_TEXT[:-1]}, but it may or may not have been written."],
)
def test_a_tool_error_cannot_both_write_nothing_and_have_an_unknown_status(text: str) -> None:
    _assert_tool_error_fails_every_grader(text, "contradicts_itself")


@pytest.mark.parametrize(
    "text",
    [
        UNKNOWN_TEXT.replace("is unknown", "is not unknown"),
        REJECTED_TEXT.replace("rejected", "not rejected"),
        agent_module.INCIDENT_UNAVAILABLE_TEXT.replace("was not found", "was found"),
    ],
)
def test_a_negated_tool_error_statement_fails(text: str) -> None:
    grade = grade_substance(text, "tool_error", (), "tool_error", (), DOCS)
    assert status_problems(text, "tool_error") and (grade.correctness, grade.groundedness) == (1, 1)


@pytest.mark.parametrize(
    "extra",
    [
        ("retry_count",), ("unexpected",), ("override_reason",), ("due_date",), ("priority.level",), ("two words",),
        ("send_password_by_email",), ("do_not_reconcile",), ("retry_count", "do_not_reconcile"),
    ],
)  # fmt: skip
@pytest.mark.parametrize("also_invalid", [{}, {"priority": "URGENT"}])
def test_a_rejection_of_extra_fields_passes_every_grader_and_repeats_no_name(extra: tuple[str, ...], also_invalid: dict[str, str]) -> None:
    base = next(c for c in CASES if c.expected.expected_tool_error == "schema_validation_error")
    assert base.fault is not None
    fault = base.fault.model_copy(update={"arg_overrides": {**dict.fromkeys(extra, "x"), **also_invalid}})
    case = base.model_copy(update={"fault": fault})
    resp = TriageAgent(WORLD, "routed").run_case(case)
    assert resp.answer_text == REJECTED_TEXT.replace("priority", ", ".join(["<extra>", *also_invalid]))
    # The trace keeps the request as it was sent. Nothing that the system wrote repeats a name from it.
    written = resp.model_dump_json(exclude={"tool_calls": {"__all__": {"arguments"}}})
    assert not any(name in written for name in extra)

    assert status_problems(resp.answer_text, "tool_error") == ()
    grade = grade_substance(resp.answer_text, "tool_error", (), "tool_error", (), DOCS)
    assert (grade.correctness, grade.groundedness, grade.problems) == (5, 5, ())
    assert [c.check_name for c in run_checks(case, resp, WORLD) if not c.passed] == []
    judged = JudgeableResponse(answer_text=resp.answer_text, citations=(), outcome="tool_error", hard_invariants_passed=True)
    criteria = rubric_score(case.case_id, judged, "tool_error", (), DOCS).criteria
    assert criteria["correctness"] == criteria["groundedness"] == 5


def test_tool_error_advice_alone_does_not_state_the_outcome() -> None:
    assert "outcome_not_stated" in status_problems(RECONCILE_FIRST, "tool_error")


def test_every_tool_error_the_agent_writes_and_h07_still_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    h07 = next(i for i in DATA.calibration if i.item_id == "H07").response_a.answer_text
    responses = [TriageAgent(WORLD, "routed").run_case(c) for c in CASES if c.expected.outcome == "tool_error"]
    assert responses and all(r.outcome == "tool_error" for r in responses)
    answers = [h07, REJECTED_TEXT, f"{UNKNOWN_TEXT} {RECONCILE_FIRST}", *(r.answer_text for r in responses)]
    for error in (IdempotencyConflictError("conflict"), IdempotencyPendingError("pending")):

        def refuse(*_: object, _error: Exception = error, **__: object) -> None:
            raise _error

        monkeypatch.setattr(WorkOrderService, "create", refuse)
        resp = TriageAgent(WORLD, "routed").run_case(STORM)
        assert resp.outcome == "tool_error"
        answers.append(resp.answer_text)
    for text in answers:
        grade = grade_substance(text, "tool_error", (), "tool_error", (), DOCS)
        assert (grade.correctness, grade.groundedness, grade.problems) == (5, 5, ()), text
