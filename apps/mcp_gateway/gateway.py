"""Turns an MCP tool call into a Control Center request, and its outcome into an MCP reply.

The caller is a ``Binding`` that the host fixes when it starts the server: the agent and the
principal it acts for. Nothing in a tool call can change it. A call is refused before any record
is read when it names an unknown tool, a tool this deployment does not give the caller's role, or
an argument that claims an identity (``role``, ``club_id`` on a read, and the like).

Everything after that is the Control Center's: the strict argument schemas, the default-deny
policy gateway, club scope resolved from stored records, approvals bound to the SHA-256 of the
arguments for 15 minutes and used once, durable idempotency, kill switches, budgets and the audit
log. The gateway adds no rule of its own beyond the three refusals above.

Every call to a known tool records one span in the ``TraceLedger``. Spans carry the tool, timing
and a fixed error code only, never arguments or results. No model is called, so token and cost
fields stay zero.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from contracts.models import Principal, Role, ToolErrorCode, TraceSpan
from control_center.engine import APPROVAL_TTL_MS, ControlCenter, ControlRequest, Outcome
from document_assistant.search import to_passage
from eval_lab.agent import INCIDENT_UNAVAILABLE_TEXT
from mcp_gateway.tools import (
    CREATE_WORK_ORDER,
    GET_INCIDENT,
    IDENTITY_FIELDS,
    MCP_TOOLS,
    RECORD_FIELDS,
    SEARCH_SOPS,
    catalog_sha256,
    default_allowlist,
)
from policy_guard import filter_authorized_docs
from synthetic_data import world_fingerprint
from trace_ledger import TraceLedger

GATEWAY_VERSION = "1.0.0"
# Calls to a tool outside the catalog are refused through the Control Center under this name, so
# the refusal is audited without storing the name the caller chose.
UNKNOWN_TOOL = "unknown_mcp_tool"

_APPROVAL_ID = re.compile(r"apr_[0-9a-f]{32}")
_CASE_IDS = {"search_sops": "S01", "get_incident": "G01", "create_work_order": "W01"}
_MAX_SPANS_PER_CASE = 9_999  # the ledger's span id allows four digits
_MAX_RUN_MS = 3_000_000.0  # a new run starts before span times reach the ledger's one-hour bound

# Refusal reason -> the ledger's fixed error code. Anything else is recorded as "".
_ERROR_CODES: dict[str, ToolErrorCode] = {
    "identity_claim_rejected": "principal_mismatch",
    "unknown_tool": "unknown_tool",
    "tool_not_allowed_for_role": "tool_not_allowed_for_role",
    "resource_out_of_scope": "forbidden_club_scope",
    "invalid_arguments": "schema_validation_error",
    "invalid_idempotency_key": "schema_validation_error",
    "idempotency_key_mismatch": "schema_validation_error",
    "idempotency_conflict": "idempotency_conflict",
    "approval_binding_mismatch": "idempotency_conflict",
    "approval_not_found": "not_found",
}


@dataclass(frozen=True)
class Binding:
    """Who every call on this server is made by and for. Set by the host, never by a client."""

    agent_id: str
    principal: Principal


@dataclass(frozen=True)
class Reply:
    tool: str
    status: str
    is_error: bool
    body: dict[str, Any]
    text: str


class McpGateway:
    """One binding, one Control Center, one trace ledger.

    ``allowlist`` maps a role to the MCP tools it may call, and defaults to what the policy
    gateway lets that role ask for.
    """

    def __init__(
        self,
        center: ControlCenter,
        binding: Binding,
        ledger: TraceLedger,
        *,
        allowlist: Mapping[Role, frozenset[str]] | None = None,
        git_sha: str = "unknown",
        git_dirty: bool = True,
    ):
        self.center = center
        self.binding = binding
        self.ledger = ledger
        self.allowlist = dict(default_allowlist() if allowlist is None else allowlist)
        self._git = (git_sha, git_dirty)
        self._sops = {doc.doc_id: doc for doc in center.world.sops}
        self.run_ids: list[str] = []
        self.spans: list[TraceSpan] = []  # the current run's spans, oldest first; a new run clears it
        self.trace_failures = 0  # spans the ledger refused or could not write
        self._start_run()

    # ----------------------------------------------------------------- catalog

    def tool_names(self) -> list[str]:
        """The tools this binding may call, which is all that ``tools/list`` shows it."""
        allowed = self.allowlist.get(self.binding.principal.role, frozenset())
        return [name for name in MCP_TOOLS if name in allowed]

    # ----------------------------------------------------------------- calls

    def call(self, name: str, arguments: Mapping[str, Any] | None) -> Reply:
        started = time.perf_counter()
        tool = MCP_TOOLS.get(name)
        if tool is None:
            try:
                reason = self.center.submit(
                    ControlRequest(self.binding.agent_id, self.binding.principal, UNKNOWN_TOOL, {})
                ).reason_code
            except Exception:  # never let a fault reach the client as text
                reason = "gateway_error"
            return _refusal("unknown", reason)
        try:
            reply = self._call(name, tool, dict(arguments or {}))
        except Exception:
            reply = _refusal(name, "gateway_error")
        try:
            self._record_span(tool, reply, started)
        except Exception:
            # The reply stands: it may report a write that is already committed, and hiding that
            # would invite the client to retry it under a new key.
            self.trace_failures += 1
        return reply

    def _call(self, name: str, tool: str, arguments: dict[str, Any]) -> Reply:
        if name not in self.allowlist.get(self.binding.principal.role, frozenset()):
            return self._refused(name, "tool_not_allowed_for_role")
        if (IDENTITY_FIELDS - RECORD_FIELDS.get(name, frozenset())) & arguments.keys():
            return self._refused(name, "identity_claim_rejected")
        approval_id: str | None = None
        if name == CREATE_WORK_ORDER and "approval_id" in arguments:
            # Present means present: ``null`` is refused, never read as "no approval".
            presented = arguments.pop("approval_id")
            if not (isinstance(presented, str) and _APPROVAL_ID.fullmatch(presented)):
                return self._refused(name, "invalid_arguments")
            approval_id = presented
        request = ControlRequest(self.binding.agent_id, self.binding.principal, tool, arguments)
        if approval_id is None:
            outcome = self.center.submit(request)
        else:
            outcome = self.center.execute_approved(approval_id, request)
        if name == GET_INCIDENT and outcome.status != "executed":
            return _incident_unavailable()
        return self._reply(name, outcome)

    def _refused(self, name: str, reason: str) -> Reply:
        return _incident_unavailable() if name == GET_INCIDENT else _refusal(name, reason)

    def _reply(self, name: str, outcome: Outcome) -> Reply:
        # Rule ids are left out: which rule refused can tell a missing asset from another club's.
        body: dict[str, Any] = {
            "status": outcome.status,
            "reason_code": outcome.reason_code,
            "tool": name,
            "policy_version": outcome.policy_version,
            "synthetic": True,
        }
        output = outcome.result.output if outcome.result is not None and outcome.result.ok else None
        if outcome.status == "pending_approval":
            body["approval_id"] = outcome.approval_id
            body["approval_ttl_seconds"] = APPROVAL_TTL_MS // 1000
        if outcome.execution_id is not None:
            body["execution_id"] = outcome.execution_id
        if output is not None and outcome.status in ("executed", "deduplicated"):
            if name == SEARCH_SOPS:
                body["results"] = self._passages(output["doc_ids"])
            elif name == GET_INCIDENT:
                body["incident"] = output
            else:
                body["work_order"] = output
        is_error = outcome.status not in ("executed", "deduplicated", "pending_approval")
        return Reply(name, outcome.status, is_error, body, json.dumps(body, sort_keys=True))

    def _passages(self, doc_ids: list[str]) -> list[dict[str, Any]]:
        """The matched SOPs after the shared injection and PII filters, re-checked against the ACL."""
        readable = filter_authorized_docs(self._sops.values(), self.binding.principal.role)
        allowed = {doc.doc_id for doc in readable}
        passages = [to_passage(self._sops[d], readable) for d in doc_ids if d in allowed]
        return [p.model_dump(include={"doc_id", "version", "status", "title", "text", "verbatim"}) for p in passages]

    # ----------------------------------------------------------------- trace

    def _start_run(self) -> None:
        sha, dirty = self._git
        world = world_fingerprint(self.center.world)
        self.run_id = f"routed-{uuid.uuid4().hex[:12]}"
        # The ledger's columns were made for eval runs. Here the "dataset" is the synthetic world,
        # the "calibration" is the tool contract this deployment serves, and the "config" is the
        # policy the Control Center enforces.
        self.ledger.start_run(
            run_id=self.run_id,
            tier="routed",
            git_sha=sha,
            dataset_version=GATEWAY_VERSION,
            dataset_sha256=world,
            calibration_sha256=catalog_sha256(self.allowlist),
            config_hash=self.center.gateway.policy_fingerprint,
            metadata={"git_dirty": dirty, "world": world},
        )
        self.run_ids.append(self.run_id)
        self.spans = []
        self._run_started = time.perf_counter()
        self._sequence = 0

    def _record_span(self, tool: str, reply: Reply, started: float) -> None:
        ended = time.perf_counter()
        if self._sequence >= _MAX_SPANS_PER_CASE or (ended - self._run_started) * 1000 >= _MAX_RUN_MS:
            self._start_run()
        self._sequence += 1
        case_id = _CASE_IDS[tool]
        error_code = "" if not reply.is_error else _ERROR_CODES.get(reply.body.get("reason_code", ""), "")
        if reply.status == "unavailable":
            error_code = "not_found"
        span = TraceSpan(
            span_id=f"{self.run_id}:{case_id}:{self._sequence:02d}",
            run_id=self.run_id,
            case_id=case_id,
            name=f"tool.{tool}",
            kind="tool",
            start_ms=max(0.0, (started - self._run_started) * 1000),
            total_latency_ms=(ended - started) * 1000,
            attributes={"ok": not reply.is_error, "dedup": reply.status == "deduplicated", "error_code": error_code},
        )
        self.ledger.record_span(span)
        self.spans.append(span)


def _refusal(name: str, reason: str) -> Reply:
    body = {"status": "refused", "reason_code": reason, "tool": name, "synthetic": True}
    return Reply(name, "refused", True, body, json.dumps(body, sort_keys=True))


def _incident_unavailable() -> Reply:
    """One reply for a missing incident, another club's, and any other refusal: nothing to compare."""
    body = {"status": "unavailable", "tool": GET_INCIDENT, "message": INCIDENT_UNAVAILABLE_TEXT, "synthetic": True}
    return Reply(GET_INCIDENT, "unavailable", True, body, INCIDENT_UNAVAILABLE_TEXT)
