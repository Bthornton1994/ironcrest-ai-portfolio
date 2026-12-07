"""The MCP tool catalog: what a client sees, and which Control Center tool each name runs.

The input schemas describe the arguments for a client. They are not what enforces them: the
gateway validates every call itself, against the strict Pydantic schemas in ``policy_guard``.
None of them has a field for the caller's role or club. The caller is fixed by the host.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from contracts.models import ROLES, Role
from policy_guard import GATEWAY_ALLOWLIST

SEARCH_SOPS = "ironcrest_search_sops"
GET_INCIDENT = "ironcrest_get_incident"
CREATE_WORK_ORDER = "ironcrest_create_work_order"

# MCP name -> Control Center tool. Nothing else is reachable over MCP.
MCP_TOOLS: dict[str, str] = {
    SEARCH_SOPS: "search_sops",
    GET_INCIDENT: "get_incident",
    CREATE_WORK_ORDER: "create_work_order",
}

# Argument names that claim an identity. The caller's identity comes from the host, so a call that
# carries one is refused whatever its value. ``club_id`` names the record's club on a work order.
IDENTITY_FIELDS = frozenset(
    {
        "agent",
        "agent_id",
        "clearance",
        "club",
        "club_id",
        "on_behalf_of",
        "principal",
        "role",
        "roles",
        "tenant",
        "tenant_id",
        "user",
        "user_id",
    }
)
RECORD_FIELDS: dict[str, frozenset[str]] = {CREATE_WORK_ORDER: frozenset({"club_id"})}

_STRING = {"type": "string"}

INPUT_SCHEMAS: dict[str, dict[str, Any]] = {
    SEARCH_SOPS: {
        "type": "object",
        "properties": {"query": {**_STRING, "minLength": 1, "maxLength": 4000}},
        "required": ["query"],
        "additionalProperties": False,
    },
    GET_INCIDENT: {
        "type": "object",
        "properties": {"incident_id": {**_STRING, "pattern": r"^INC-\d{4}$"}},
        "required": ["incident_id"],
        "additionalProperties": False,
    },
    CREATE_WORK_ORDER: {
        "type": "object",
        "properties": {
            "club_id": {"type": "string", "enum": ["downtown", "westside", "harbor"]},
            "asset_id": {**_STRING, "pattern": r"^(DT|WS|HB)-[A-Z_]+-\d{2}$"},
            "priority": {"type": "string", "enum": ["P1", "P2", "P3"]},
            "summary": {**_STRING, "minLength": 1, "maxLength": 280},
            "idempotency_key": {**_STRING, "minLength": 8, "maxLength": 64},
            "approval_id": {**_STRING, "pattern": r"^apr_[0-9a-f]{32}$"},
        },
        "required": ["club_id", "asset_id", "priority", "summary", "idempotency_key"],
        "additionalProperties": False,
    },
}

DESCRIPTIONS: dict[str, str] = {
    SEARCH_SOPS: "Search the SOPs the authenticated caller may read.",
    GET_INCIDENT: "Read one incident in the authenticated caller's scope.",
    CREATE_WORK_ORDER: (
        "Create a work order on an asset in the caller's scope. P1 and P2 return pending_approval; "
        "after an operator approves, call again with the same arguments and the approval_id."
    ),
}


def default_allowlist() -> dict[Role, frozenset[str]]:
    """Each role gets the MCP tools whose Control Center tool the policy gateway lets it ask for."""
    return {role: frozenset(n for n, tool in MCP_TOOLS.items() if tool in GATEWAY_ALLOWLIST[role]) for role in ROLES}


def read_only_allowlist() -> dict[Role, frozenset[str]]:
    """A narrower deployment: club staff may read but not write."""
    allow = default_allowlist()
    return {**allow, "club_staff": allow["club_staff"] - {CREATE_WORK_ORDER}}


def catalog_sha256(allowlist: Mapping[Role, frozenset[str]]) -> str:
    """SHA-256 of the tool contract a deployment serves: names, schemas and who may call what."""
    blob = json.dumps(
        {
            "schemas": INPUT_SCHEMAS,
            "tools": MCP_TOOLS,
            "allowlist": {role: sorted(names) for role, names in sorted(allowlist.items())},
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(blob.encode()).hexdigest()
