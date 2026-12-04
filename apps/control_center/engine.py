"""Runs agent requests through policy, approval, kill switch, budget and single-write execution.

An action that changes something goes through these steps. Each one commits before the next.

1. Admit (control store, one transaction): re-check policy version and fingerprint, binding,
   expiry, kill switch and budget; consume the approval; reserve the spend; record the execution
   as ``executing`` with its attempt number.
2. Claim the idempotency key (idempotency store).
3. Write (back office). It refuses a second record for the request, and a revoked attempt.
4. Complete the claim (idempotency store).
5. Record ``succeeded`` (control store).

A failure before step 3 releases the claim and dead-letters the request. A failure from step 3 on
keeps the claim, and the outcome is unknown until an operator reconciles it against the back
office. If the process dies, the execution stays ``executing``. It is reconciled the same way,
after a grace period. Reconciling a request that has no record revokes its attempt, so a writer
that was only stalled cannot write when it continues.

Reconciling takes place inside one control store transaction, and a replay is admitted in another.
No replay can therefore start during one, and it cannot touch the claim of a later attempt.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, SecretStr, ValidationError

from contracts.models import ClubId, Principal, ToolCallRequest, ToolCallResult
from control_center.backoffice import BackOffice, WriteFenced
from control_center.identity import (
    AGENT_ID,
    DEFAULT_AGENTS,
    DEFAULT_OPERATORS,
    KDF_ITERATIONS,
    OPERATOR_ID,
    ControlRefused,
    Operator,
    clean_text,
    hash_credential,
    may_govern_request,
    may_set_budget,
    may_set_kill_switch,
    new_credential,
    verify_credential,
)
from control_center.store import (
    MAX_CAP_MICRO,
    MICRO,
    SCOPES,
    ControlStore,
    ControlTx,
    SqliteDeadLetterQueue,
    create_private_file,
)
from eval_lab.retrieval import search, vocabulary
from policy_guard import (
    GATEWAY_ALLOWLIST,
    READ_TOOLS,
    TOOL_SCHEMAS,
    CircuitBreaker,
    CircuitOpenError,
    Clock,
    IdempotencyConflictError,
    PolicyDecision,
    PolicyGateway,
    PolicyRequest,
    SqliteIdempotencyStore,
    ToolRouter,
    TransientError,
    WallClock,
    filter_authorized_docs,
    find_pii,
)
from synthetic_data import generate_world

APPROVAL_TTL_MS = 15 * 60 * 1000
# A process that dies mid-write leaves ``executing``. So does one that is still writing, so a write
# that is merely slow gets this long to finish. A slower one is safe too, but its attempt is revoked.
RECONCILE_GRACE_MS = 60 * 1000

# Simulated cost per call, in millionths of a USD. No money or model call is involved.
TOOL_COST_MICRO: dict[str, int] = {
    "search_sops": 2_000,
    "get_incident": 1_000,
    "create_work_order": 250_000,
    "escalate_incident": 100_000,
    "export_vendor_rate_card": 500_000,
}

_IDEMPOTENCY_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{7,63}")
_RECORD_ID = re.compile(r"(?:apr|exe)_[0-9a-f]{32}")
_FREE_TEXT = ("query", "summary", "reason", "vendor")

Status = Literal["executed", "deduplicated", "pending_approval", "refused", "dead_lettered", "write_status_unknown"]
Fault = Callable[[str], None]  # called with "before_write" and "after_write"; may raise


@dataclass(frozen=True)
class ControlRequest:
    """A tool call by ``agent_id`` for a caller. The host sets both identities, never the model."""

    agent_id: str
    on_behalf_of: Principal
    tool_name: str
    arguments: dict[str, Any] = field(repr=False)
    idempotency_key: str | None = None


@dataclass(frozen=True)
class Outcome:
    status: Status
    reason_code: str
    tool_name: str
    policy_version: str
    rule_ids: tuple[str, ...] = ()
    approval_id: str | None = None
    execution_id: str | None = None
    result: ToolCallResult | None = None


@dataclass(frozen=True)
class _Prepared:
    """A validated request: free text cleaned, target club resolved from trusted records."""

    request: ControlRequest
    args: dict[str, Any]
    args_json: str
    args_sha256: str
    target_club: ClubId
    decision: PolicyDecision
    key: str  # empty for reads

    @property
    def tool(self) -> str:
        return self.request.tool_name

    @property
    def scope_key(self) -> str:
        return f"{self.target_club}:{self.tool}:{self.key}"

    def columns(self) -> dict[str, Any]:
        return {
            "agent_id": self.request.agent_id,
            "on_behalf_of_role": self.request.on_behalf_of.role,
            "on_behalf_of_club": self.request.on_behalf_of.club_id,
            "tool_name": self.tool,
            "args_json": self.args_json,
            "canonical_args_sha256": self.args_sha256,
            "target_club_id": self.target_club,
            "idempotency_key": self.key,
            "scope_key": self.scope_key,
            "policy_version": self.decision.policy_version,
            "policy_fingerprint": self.decision.policy_fingerprint,
        }


# An approval or execution answers a request only if all of these agree.
_IDENTITY_COLUMNS = (
    "agent_id",
    "on_behalf_of_role",
    "on_behalf_of_club",
    "tool_name",
    "canonical_args_sha256",
    "target_club_id",
    "idempotency_key",
)


def _fingerprint(row: dict[str, Any]) -> str:
    blob = json.dumps([row[c] for c in _IDENTITY_COLUMNS], separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


class _NotWritten(Exception):
    """The router refused the call, so no handler ran."""


class ControlCenter:
    """Opens (or creates) the three files in ``directory``."""

    def __init__(
        self,
        directory: str | Path,
        *,
        clock: Clock | None = None,
        gateway: PolicyGateway | None = None,
        agents: frozenset[str] = DEFAULT_AGENTS,
        fault: Fault | None = None,
    ):
        root = Path(directory)
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.clock = clock or WallClock()
        self.gateway = gateway or PolicyGateway()
        self.agents = agents
        self.fault = fault
        self.world = generate_world()
        self._incidents = {i.incident_id: i for i in self.world.incidents}
        self._asset_clubs = {a.asset_id: a.club_id for a in self.world.assets}
        self.store = ControlStore(root / "control.sqlite", self.clock)
        try:
            create_private_file(root / "idempotency.sqlite")
            self.idempotency = SqliteIdempotencyStore(root / "idempotency.sqlite")
            self.backoffice = BackOffice(root / "backoffice.sqlite")
        except BaseException:
            self.close()
            raise
        self.dead_letters = SqliteDeadLetterQueue(self.store)
        self.breaker = CircuitBreaker(clock=self.clock)

    def close(self) -> None:
        for name in ("backoffice", "idempotency", "store"):
            part = getattr(self, name, None)
            if part is not None:
                part.close()

    def enroll_operators(
        self,
        operators: tuple[Operator, ...] = DEFAULT_OPERATORS,
        iterations: int = KDF_ITERATIONS,
        show: Callable[[dict[str, SecretStr]], None] = lambda _: None,
    ) -> dict[str, SecretStr]:
        """Enroll all operators, or none, and return their credentials. Only hashes are kept.

        ``show`` gets the credentials before anything is committed. If it fails, or the process stops in it,
        nobody is enrolled, so no operator is left with a credential that was never seen.
        """
        issued = {operator.operator_id: new_credential() for operator in operators}
        hashed = [(operator, hash_credential(issued[operator.operator_id], iterations)) for operator in operators]
        self.store.enroll(hashed, lambda: show(issued))
        return issued

    # ----------------------------------------------------------------- agent side

    def submit(self, request: ControlRequest) -> Outcome:
        """Run a permitted request, queue one that needs approval, refuse the rest."""
        approval: dict[str, Any] | None = None
        execution: dict[str, Any] | None = None
        rule_ids: tuple[str, ...] = ()
        try:
            self._expire_approvals()
            prepared = self._prepare(request)
            rule_ids = prepared.decision.rule_ids
            reason = prepared.decision.reasons[0]
            with self.store.transaction() as tx:
                self._audit_decision(tx, request, prepared.decision)
            with self.store.transaction() as tx:
                tx.require_running(prepared.target_club, request.on_behalf_of.club_id)
                if prepared.tool in READ_TOOLS:
                    tx.charge(prepared.target_club, prepared.tool, TOOL_COST_MICRO[prepared.tool])
                else:
                    previous = tx.row("SELECT * FROM executions WHERE scope_key = ?", prepared.scope_key)
                    if previous is not None:
                        return self._answer_from(tx, previous, prepared)
                    approval = tx.row(
                        "SELECT * FROM approvals WHERE scope_key = ? AND status IN ('pending', 'approved')",
                        prepared.scope_key,
                    )
                    if approval is not None:
                        if _fingerprint(approval) != _fingerprint(prepared.columns()):
                            raise ControlRefused("idempotency_conflict")
                        if tx.now_ms >= approval["expires_at_ms"]:  # since _expire_approvals ran
                            raise ControlRefused("approval_expired")
                        self._require_current_policy(approval)
                    elif prepared.decision.effect == "require_approval":
                        tx.require_budget(prepared.target_club, TOOL_COST_MICRO[prepared.tool])
                        approval = {
                            "approval_id": f"apr_{uuid.uuid4().hex}",
                            **prepared.columns(),
                            "created_at_ms": tx.now_ms,
                            "expires_at_ms": tx.now_ms + APPROVAL_TTL_MS,
                            "status": "pending",
                        }
                        tx.insert("approvals", **approval)
                        tx.audit(
                            "approval_requested",
                            request.agent_id,
                            "pending",
                            reason,
                            about=approval,
                            rule_ids=list(rule_ids),
                        )
                    else:
                        execution = self._admit(tx, prepared, approval_id=None)
        except ControlRefused as exc:
            return self._refuse(request, "submit", exc.code, rule_ids)
        if approval is not None:
            return self._outcome("pending_approval", reason, prepared, approval_id=approval["approval_id"])
        if execution is not None:
            return self._run(execution, request.agent_id)
        return self._run_read(prepared)

    def execute_approved(self, approval_id: str, request: ControlRequest) -> Outcome:
        """Resume an approved request. The agent presents it again and it must match exactly."""
        try:
            self._expire_approvals()
            prepared = self._prepare(request)
            with self.store.transaction() as tx:
                approval = tx.row("SELECT * FROM approvals WHERE approval_id = ?", approval_id)
                if approval is None:
                    raise ControlRefused("approval_not_found")
                if _fingerprint(approval) != _fingerprint(prepared.columns()):
                    raise ControlRefused("approval_binding_mismatch")
                if approval["status"] != "approved":
                    raise ControlRefused(f"approval_{approval['status']}")
                if tx.now_ms >= approval["expires_at_ms"]:
                    raise ControlRefused("approval_expired")
                self._require_current_policy(approval)
                tx.require_running(prepared.target_club, request.on_behalf_of.club_id)
                tx.db.execute("UPDATE approvals SET status = 'consumed' WHERE approval_id = ?", (approval_id,))
                tx.audit("approval_consumed", request.agent_id, "consumed", "single_use", about=approval)
                execution = self._admit(tx, prepared, approval_id)
        except ControlRefused as exc:
            return self._refuse(request, "execute_approved", exc.code, subject_id=approval_id)
        return self._run(execution, request.agent_id)

    # ----------------------------------------------------------------- operator side

    def approve(self, operator_id: str, credential: SecretStr, approval_id: str, reason: str) -> None:
        self._decide(operator_id, credential, approval_id, reason, "approved")

    def deny(self, operator_id: str, credential: SecretStr, approval_id: str, reason: str) -> None:
        self._decide(operator_id, credential, approval_id, reason, "denied")

    def _decide(self, operator_id: str, credential: SecretStr, approval_id: str, reason: str, status: str) -> None:
        with self._operator_action("approval_decided", operator_id, credential, reason, approval_id) as (who, note):
            self._expire_approvals()
            with self.store.transaction() as tx:
                approval = tx.row("SELECT * FROM approvals WHERE approval_id = ?", approval_id)
                if approval is None:
                    raise ControlRefused("approval_not_found")
                _require_authority(who, approval)
                if approval["status"] != "pending":
                    raise ControlRefused(f"approval_{approval['status']}")
                if tx.now_ms >= approval["expires_at_ms"]:
                    raise ControlRefused("approval_expired")
                if status == "approved":
                    self._require_current_policy(approval)
                tx.db.execute(
                    "UPDATE approvals SET status = ?, decided_by = ? WHERE approval_id = ?",
                    (status, who.operator_id, approval_id),
                )
                tx.audit("approval_decided", who.operator_id, status, "operator_decision", about=approval, note=note)

    def set_kill_switch(
        self, operator_id: str, credential: SecretStr, scope: str, *, engaged: bool, reason: str
    ) -> None:
        """Stop or restart every agent call in a club or everywhere, reads included."""
        with self._operator_action("kill_switch_changed", operator_id, credential, reason, scope) as (who, note):
            if scope not in SCOPES:
                raise ControlRefused("invalid_scope")
            if not may_set_kill_switch(who, scope):
                raise ControlRefused("operator_not_authorized")
            with self.store.transaction() as tx:
                current = tx.row(
                    "SELECT engaged, role FROM kill_switches LEFT JOIN operators ON operator_id = changed_by"
                    " WHERE scope = ?",
                    scope,
                )
                assert current is not None
                stopped_by_compliance = current["engaged"] and current["role"] == "corporate_compliance"
                if stopped_by_compliance and who.role != "corporate_compliance":
                    # A manager may neither release this stop nor take it over to release it later.
                    raise ControlRefused("operator_not_authorized")
                tx.db.execute(
                    "UPDATE kill_switches SET engaged = ?, changed_by = ?, reason = ?, changed_at_ms = ?"
                    " WHERE scope = ?",
                    (1 if engaged else 0, who.operator_id, note, tx.now_ms, scope),
                )
                state = "engaged" if engaged else "released"
                tx.audit(
                    "kill_switch_changed", who.operator_id, state, "operator_decision", subject_id=scope, note=note
                )

    def set_budget_cap(self, operator_id: str, credential: SecretStr, scope: str, cap_usd: float, reason: str) -> None:
        """Cap total simulated spend. It is a lifetime total, and 0 stops all further spend."""
        with self._operator_action("budget_cap_changed", operator_id, credential, reason, scope) as (who, note):
            if scope not in SCOPES:
                raise ControlRefused("invalid_scope")
            if not may_set_budget(who):
                raise ControlRefused("operator_not_authorized")
            cap = _cap_micro(cap_usd)
            with self.store.transaction() as tx:
                tx.db.execute(
                    "UPDATE budget_caps SET cap_micro_usd = ?, changed_by = ?, reason = ?, changed_at_ms = ?"
                    " WHERE scope = ?",
                    (cap, who.operator_id, note, tx.now_ms, scope),
                )
                tx.audit(
                    "budget_cap_changed",
                    who.operator_id,
                    "ok",
                    "operator_decision",
                    subject_id=scope,
                    cap_micro_usd=cap,
                    note=note,
                )

    def replay_dead_letter(self, operator_id: str, credential: SecretStr, execution_id: str, reason: str) -> Outcome:
        """Run a dead-lettered request again under its original idempotency key.

        Any approval was consumed by the first attempt. The operator who replays has the authority
        to approve the request, and their decision takes its place.
        """
        with self._operator_action("dead_letter_replayed", operator_id, credential, reason, execution_id) as (
            who,
            note,
        ):
            with self.store.transaction() as tx:
                execution = _execution_for(tx, who, execution_id)
                if execution["status"] in ("executing", "unknown"):
                    raise ControlRefused("write_status_unknown")
                if execution["status"] != "dead_letter":
                    raise ControlRefused("not_dead_lettered")
                self._require_current_policy(execution)
                club, tool = execution["target_club_id"], execution["tool_name"]
                tx.require_running(club, execution["on_behalf_of_club"])
                tx.charge(club, tool, TOOL_COST_MICRO[tool], execution_id)
                tx.move(execution, "executing", "dead_letter_replay")
                tx.audit(
                    "dead_letter_replayed",
                    who.operator_id,
                    "admitted",
                    "operator_decision",
                    about=execution,
                    note=note,
                )
                execution = _execution_for(tx, who, execution_id)
        return self._run(execution, who.operator_id)

    def reconcile_pending_write(
        self, operator_id: str, credential: SecretStr, execution_id: str, reason: str
    ) -> Outcome:
        """Settle an unknown write from what the back office holds. This never writes there itself.

        If the record exists, the execution succeeded. If it does not, the attempt is revoked, the
        claim is released and the request is dead-lettered, which makes an explicit replay safe.

        One transaction covers all of it, so the attempt that was checked is still the current one
        when its claim is settled. If this process dies, SQLite drops the transaction and its lock.
        The execution is then still unsettled, and reconciling it again gives the same answer.
        """
        with self._operator_action("write_reconciled", operator_id, credential, reason, execution_id) as (who, note):
            with self.store.transaction() as tx:
                execution = _execution_for(tx, who, execution_id)
                if execution["status"] not in ("executing", "unknown"):
                    raise ControlRefused("nothing_to_reconcile")
                if execution["status"] == "executing" and tx.now_ms - execution["updated_at_ms"] < RECONCILE_GRACE_MS:
                    raise ControlRefused("write_may_be_in_flight")
                record = self._settle_claim(execution)
                if record is not None:
                    tx.move(execution, "succeeded", "reconciled_write_found", record)
                else:
                    tx.dead_letter(execution, "reconciled_no_write")
                tx.audit(
                    "write_reconciled",
                    who.operator_id,
                    "no_write_found" if record is None else "write_found",
                    "operator_decision",
                    about=execution,
                    note=note,
                )
        if record is not None:
            return self._from_execution("executed", "reconciled_write_found", execution, record)
        return self._from_execution("dead_lettered", "reconciled_no_write", execution)

    def _settle_claim(self, execution: dict[str, Any]) -> dict[str, Any] | None:
        """Complete or release the claim to match the back office. Returns the record, if there is one.

        Call it inside the control store transaction that checked the execution: that is what keeps
        a replay from claiming the key meanwhile. Without a record, the attempt is fenced before its
        claim is released.
        """
        scope_key, fingerprint = execution["scope_key"], _fingerprint(execution)
        try:
            claim = self.idempotency.peek(scope_key, fingerprint)
            written = self.backoffice.revoke(scope_key, execution["attempts"])
            if written is None:
                if claim is not None and claim.status == "done":
                    raise ControlRefused("records_disagree")
                if claim is not None:
                    self.idempotency.release(scope_key, claim.token)
                return None
            if claim is None:
                claim = self.idempotency.claim(scope_key, fingerprint)
            if claim.status != "done":
                self.idempotency.complete(scope_key, claim.token, written)
            return written
        except IdempotencyConflictError:
            raise ControlRefused("idempotency_conflict") from None
        except RuntimeError:  # the writer itself was still running and settled the claim first
            raise ControlRefused("execution_changed_concurrently") from None

    @contextmanager
    def _operator_action(
        self, event: str, operator_id: str, credential: SecretStr, reason: str, subject_id: str
    ) -> Iterator[tuple[Operator, str]]:
        """Authenticate the operator, and audit any refusal raised inside the block."""
        actor = operator_id if operator_id in self.agents else "operator:unverified"
        try:
            found = self.store.operator(operator_id) if OPERATOR_ID.fullmatch(operator_id) else None
            verified = verify_credential(credential, found[1] if found else None)
            if found is None or not verified:
                raise ControlRefused("operator_authentication_failed")
            actor = found[0].operator_id
            note = clean_text(reason).strip()
            if not 1 <= len(note) <= 280:
                raise ControlRefused("invalid_reason")
            yield found[0], note
        except ControlRefused as exc:
            with self.store.transaction() as tx:
                tx.audit(
                    event,
                    actor,
                    "refused",
                    exc.code,
                    subject_id=_known_shape(subject_id),
                    policy_version=self.gateway.policy_version,
                )
            raise

    # ----------------------------------------------------------------- intake

    def _require_current_policy(self, row: dict[str, Any]) -> None:
        """Refuse an approval or execution that was decided under other rules, whatever their version says."""
        if row["policy_version"] != self.gateway.policy_version:
            raise ControlRefused("policy_version_mismatch")
        if row["policy_fingerprint"] != self.gateway.policy_fingerprint:
            raise ControlRefused("policy_fingerprint_mismatch")

    def _prepare(self, request: ControlRequest) -> _Prepared:
        """Validate, clean, resolve the target club and decide. Raises for anything not allowed."""
        caller = request.on_behalf_of
        if not AGENT_ID.fullmatch(request.agent_id) or request.agent_id not in self.agents:
            raise ControlRefused("unknown_agent")
        schema = TOOL_SCHEMAS.get(request.tool_name)
        if schema is None:
            raise ControlRefused("unknown_tool")
        allowed = request.tool_name in GATEWAY_ALLOWLIST[caller.role]
        args: dict[str, Any] = {}
        key = ""
        target: ClubId | None = caller.club_id
        if allowed:  # otherwise the arguments cannot matter, so they are never read
            args = _clean_args(schema, request.arguments)
            key = _idempotency_key(request, args)
            target = self._target_club(request.tool_name, args, caller)
        decision = self.gateway.evaluate(
            PolicyRequest(request.agent_id, caller, request.tool_name, target, args.get("priority"))
        )
        if decision.effect == "forbid":
            with self.store.transaction() as tx:
                self._audit_decision(tx, request, decision)
            raise ControlRefused(decision.reasons[0])
        if not allowed or target is None:
            # The shipped rules forbid both of these. A changed rule set must not open them.
            raise ControlRefused("tool_not_allowed_for_role")
        blob = json.dumps(args, sort_keys=True, separators=(",", ":"))
        return _Prepared(request, args, blob, hashlib.sha256(blob.encode()).hexdigest(), target, decision, key)

    def _target_club(self, tool: str, args: dict[str, Any], caller: Principal) -> ClubId | None:
        """The club that owns the record, or ``None`` if it is missing or the request contradicts it."""
        if tool in ("get_incident", "escalate_incident"):
            incident = self._incidents.get(args["incident_id"])
            return None if incident is None else incident.club_id
        if tool == "create_work_order":
            club = self._asset_clubs.get(args["asset_id"])
            return club if club == args["club_id"] else None
        return caller.club_id

    @staticmethod
    def _audit_decision(tx: ControlTx, request: ControlRequest, decision: PolicyDecision) -> None:
        tx.audit(
            "policy_decision",
            request.agent_id,
            decision.effect,
            decision.reasons[0],
            tool_name=request.tool_name,
            club_id=request.on_behalf_of.club_id,
            policy_version=decision.policy_version,
            policy_fingerprint=decision.policy_fingerprint,
            on_behalf_of_role=request.on_behalf_of.role,
            rule_ids=list(decision.rule_ids),
            reasons=list(decision.reasons),
        )

    def _expire_approvals(self) -> None:
        with self.store.transaction() as tx:
            due = tx.db.execute(
                "SELECT approval_id FROM approvals WHERE status IN ('pending', 'approved') AND expires_at_ms <= ?",
                (tx.now_ms,),
            ).fetchall()
            for (approval_id,) in due:
                tx.db.execute("UPDATE approvals SET status = 'expired' WHERE approval_id = ?", (approval_id,))
                approval = tx.row("SELECT * FROM approvals WHERE approval_id = ?", approval_id)
                tx.audit("approval_expired", "system", "expired", "ttl_elapsed", about=approval)

    @staticmethod
    def _admit(tx: ControlTx, prepared: _Prepared, approval_id: str | None) -> dict[str, Any]:
        """Record the execution and reserve its spend, in the transaction that authorised it."""
        execution = {
            "execution_id": f"exe_{uuid.uuid4().hex}",
            **prepared.columns(),
            "approval_id": approval_id,
            "status": "executing",
            "attempts": 1,
            "reason_code": "admitted",
            "updated_at_ms": tx.now_ms,
        }
        tx.insert("executions", **execution)
        tx.charge(prepared.target_club, prepared.tool, TOOL_COST_MICRO[prepared.tool], execution["execution_id"])
        tx.audit("execution_admitted", prepared.request.agent_id, "admitted", "controls_passed", about=execution)
        return execution

    def _answer_from(self, tx: ControlTx, previous: dict[str, Any], prepared: _Prepared) -> Outcome:
        """Answer a repeated key from its first use. Never runs anything."""
        if _fingerprint(previous) != _fingerprint(prepared.columns()):
            raise ControlRefused("idempotency_conflict")
        status: Status
        if previous["status"] == "succeeded":
            status, reason = "deduplicated", "already_executed"
        elif previous["status"] == "dead_letter":
            status, reason = "dead_lettered", "operator_replay_required"
        else:
            status, reason = "write_status_unknown", "operator_reconciliation_required"
        tx.audit("repeated_request", prepared.request.agent_id, status, reason, about=previous)
        output = json.loads(previous["result_json"]) if previous["result_json"] else None
        return self._from_execution(status, reason, previous, output)

    # ----------------------------------------------------------------- execution

    def _run_read(self, prepared: _Prepared) -> Outcome:
        caller = prepared.request.on_behalf_of
        handlers = {"search_sops": self._search_sops, "get_incident": self._get_incident}
        result = ToolRouter(handlers, GATEWAY_ALLOWLIST).dispatch(
            caller, ToolCallRequest(tool_name=prepared.tool, arguments=prepared.args, role=caller.role)
        )
        status: Status = "executed" if result.ok else "refused"
        reason = result.error_code or prepared.decision.reasons[0]
        with self.store.transaction() as tx:
            tx.audit(
                "execution_result",
                prepared.request.agent_id,
                status,
                reason,
                tool_name=prepared.tool,
                club_id=prepared.target_club,
                policy_version=prepared.decision.policy_version,
            )
        return self._outcome(status, reason, prepared, result=result)

    def _search_sops(self, args: Any, caller: Principal) -> dict[str, Any]:
        corpus = filter_authorized_docs(self.world.sops, caller.role)
        _, hits = search(args.query, corpus, vocabulary(corpus))
        return {"doc_ids": [doc.doc_id for hit in hits if (doc := hit.active_doc()) is not None]}

    def _get_incident(self, args: Any, _caller: Principal) -> dict[str, Any]:
        # Structured fields only. The free text is untrusted and may hold personal data.
        incident = self._incidents[args.incident_id]
        return {
            "incident_id": incident.incident_id,
            "club_id": incident.club_id,
            "asset_id": incident.asset_id,
            "severity": incident.severity,
        }

    def _run(self, execution: dict[str, Any], actor: str) -> Outcome:
        """Steps 2 to 5 for an admitted execution."""
        scope_key = execution["scope_key"]
        args = json.loads(execution["args_json"])
        try:
            claim = self.idempotency.claim(scope_key, _fingerprint(execution))
        except (IdempotencyConflictError, sqlite3.Error):
            return self._unknown(execution, actor, "claim_failed")
        if claim.status != "claimed":
            # The two stores disagree about this key, so do not write.
            return self._unknown(execution, actor, "claim_already_held")

        write_started = False

        def write(_args: BaseModel, _caller: Principal) -> dict[str, Any]:
            nonlocal write_started
            if self.fault is not None:
                self.fault("before_write")
            write_started = True
            record = self.backoffice.write(
                reference=scope_key,
                attempt=execution["attempts"],
                tool_name=execution["tool_name"],
                club_id=execution["target_club_id"],
                subject=args.get("asset_id") or args.get("incident_id") or "SOP-VENDOR-v1",
                note=args.get("summary") or args.get("reason") or args["vendor"],
            )
            if self.fault is not None:
                self.fault("after_write")
            return record

        caller = Principal(role=execution["on_behalf_of_role"], club_id=execution["on_behalf_of_club"])
        router = ToolRouter({execution["tool_name"]: write}, GATEWAY_ALLOWLIST)
        call = ToolCallRequest(tool_name=execution["tool_name"], arguments=args, role=caller.role)

        def dispatch() -> ToolCallResult:
            result = router.dispatch(caller, call)
            if not result.ok:
                raise _NotWritten
            return result

        try:
            result = self.breaker.call(dispatch)
        except WriteFenced:
            return self._fenced(execution, actor, claim.token)
        except Exception as exc:
            if write_started:
                return self._unknown(execution, actor, "failed_after_write_started")
            reason = _failure_code(exc)
            try:
                self.idempotency.release(scope_key, claim.token)
                self.dead_letters.push(scope_key, reason, args, execution["attempts"])
            except (sqlite3.Error, ControlRefused):
                return self._unknown(execution, actor, "dead_letter_failed")
            return self._from_execution("dead_lettered", reason, execution)
        try:
            self.idempotency.complete(scope_key, claim.token, result.output)
            with self.store.transaction() as tx:
                tx.move(execution, "succeeded", "written_once", result.output)
                tx.audit("execution_result", actor, "executed", "written_once", about=execution)
        except (sqlite3.Error, RuntimeError, ControlRefused):
            return self._unknown(execution, actor, "result_not_recorded")
        return self._from_execution("executed", "written_once", execution, result.output)

    def _fenced(self, execution: dict[str, Any], actor: str, token: str) -> Outcome:
        """An operator revoked this attempt while it was stalled. It wrote nothing.

        The execution is now the operator's to settle or replay, so its status is left alone. Only
        this attempt's own claim is dropped. A newer attempt holds a claim with another token.
        """
        try:
            self.idempotency.release(execution["scope_key"], token)
            with self.store.transaction() as tx:
                tx.audit(
                    "execution_result",
                    actor,
                    "refused",
                    "write_attempt_revoked",
                    about=execution,
                    attempt=execution["attempts"],
                )
        except sqlite3.Error:
            pass  # a claim that is left behind blocks a replay until it is reconciled
        return self._from_execution("refused", "write_attempt_revoked", execution)

    def _unknown(self, execution: dict[str, Any], actor: str, reason: str) -> Outcome:
        """The write may have happened. Keep the claim and wait for an operator."""
        try:
            with self.store.transaction() as tx:
                tx.move(execution, "unknown", reason)
                tx.audit("execution_result", actor, "write_status_unknown", reason, about=execution)
        except (sqlite3.Error, ControlRefused):
            pass  # it stays ``executing``, which refuses retries and replays just the same
        return self._from_execution("write_status_unknown", reason, execution)

    # ----------------------------------------------------------------- results

    def _refuse(
        self,
        request: ControlRequest,
        stage: str,
        code: str,
        rule_ids: tuple[str, ...] = (),
        subject_id: str | None = None,
    ) -> Outcome:
        # The caller chose these names, so only known ones are stored or returned.
        tool = request.tool_name if request.tool_name in TOOL_SCHEMAS else "unknown"
        agent = request.agent_id if request.agent_id in self.agents else "agent:unknown"
        with self.store.transaction() as tx:
            tx.audit(
                "request_refused",
                agent,
                "refused",
                code,
                tool_name=tool,
                club_id=request.on_behalf_of.club_id,
                subject_id=_known_shape(subject_id),
                policy_version=self.gateway.policy_version,
                stage=stage,
            )
        return Outcome("refused", code, tool, self.gateway.policy_version, rule_ids)

    @staticmethod
    def _outcome(status: Status, reason: str, prepared: _Prepared, **extra: Any) -> Outcome:
        decision = prepared.decision
        return Outcome(status, reason, prepared.tool, decision.policy_version, decision.rule_ids, **extra)

    @staticmethod
    def _from_execution(
        status: Status, reason: str, execution: dict[str, Any], output: dict[str, Any] | None = None
    ) -> Outcome:
        tool = execution["tool_name"]
        if output is not None:
            result = ToolCallResult(tool_name=tool, ok=True, output=output, deduplicated=status == "deduplicated")
        else:
            error = "write_status_unknown" if status == "write_status_unknown" else "upstream_unavailable"
            result = ToolCallResult(tool_name=tool, ok=False, error_code=error)
        return Outcome(
            status,
            reason,
            tool,
            execution["policy_version"],
            approval_id=execution["approval_id"],
            execution_id=execution["execution_id"],
            result=result,
        )


def _require_authority(operator: Operator, row: dict[str, Any]) -> None:
    if not may_govern_request(operator, row["tool_name"], row["target_club_id"]):
        raise ControlRefused("operator_not_authorized")


def _execution_for(tx: ControlTx, operator: Operator, execution_id: str) -> dict[str, Any]:
    execution = tx.row("SELECT * FROM executions WHERE execution_id = ?", execution_id)
    if execution is None:
        raise ControlRefused("execution_not_found")
    _require_authority(operator, execution)
    return execution


def _known_shape(subject_id: str | None) -> str | None:
    """An id that may be logged after a refusal. Anything else could be pasted text or a secret."""
    if subject_id is not None and (subject_id in SCOPES or _RECORD_ID.fullmatch(subject_id)):
        return subject_id
    return None


def _clean_args(schema: type[BaseModel], arguments: dict[str, Any]) -> dict[str, Any]:
    """Validated arguments with their free text cleaned. This is what is hashed, stored and run."""
    try:
        args = schema.model_validate(arguments).model_dump()
        for name in _FREE_TEXT:
            if name in args:
                args[name] = clean_text(args[name])
        return schema.model_validate(args).model_dump()  # a redaction marker can exceed the length limit
    except ValidationError:
        raise ControlRefused("invalid_arguments") from None


def _idempotency_key(request: ControlRequest, args: dict[str, Any]) -> str:
    if request.tool_name in READ_TOOLS:
        return ""
    key = request.idempotency_key if request.idempotency_key is not None else args.get("idempotency_key")
    if "idempotency_key" in args and args["idempotency_key"] != key:
        raise ControlRefused("idempotency_key_mismatch")
    if not isinstance(key, str) or not _IDEMPOTENCY_KEY.fullmatch(key) or find_pii(key) or clean_text(key) != key:
        raise ControlRefused("invalid_idempotency_key")
    return key


def _cap_micro(cap_usd: float) -> int:
    if isinstance(cap_usd, bool) or not isinstance(cap_usd, (int, float)):
        raise ControlRefused("invalid_budget_cap")
    cap = Decimal(str(cap_usd)) * MICRO
    if not cap.is_finite() or not 0 <= cap <= MAX_CAP_MICRO:
        raise ControlRefused("invalid_budget_cap")
    return int(cap)  # rounds down: never more than was asked for


def _failure_code(exc: Exception) -> str:
    if isinstance(exc, CircuitOpenError):
        return "circuit_open"
    if isinstance(exc, TransientError):
        return "upstream_unavailable"
    return "rejected_before_write" if isinstance(exc, _NotWritten) else "handler_failed"
