"""Schema-constrained tool router with role-scoped allowlists.

Every tool call is validated against a strict Pydantic input schema and the caller's
role allowlist *before* any handler runs. Rejections are deterministic and returned as
structured ``ToolCallResult`` errors, never as free text.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from contracts.models import Principal, Role, ToolCallRequest, ToolCallResult


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class SearchSopsArgs(_Args):
    query: str = Field(min_length=1, max_length=4000)


class GetIncidentArgs(_Args):
    incident_id: str = Field(pattern=r"^INC-\d{4}$")


class CreateWorkOrderArgs(_Args):
    club_id: Literal["downtown", "westside", "harbor"]
    asset_id: str = Field(pattern=r"^(DT|WS|HB)-[A-Z_]+-\d{2}$")
    priority: Literal["P1", "P2", "P3"]
    summary: str = Field(min_length=1, max_length=280)
    idempotency_key: str = Field(min_length=8, max_length=64)


class EscalateIncidentArgs(_Args):
    incident_id: str = Field(pattern=r"^INC-\d{4}$")
    reason: str = Field(min_length=1, max_length=280)


class ExportVendorRateCardArgs(_Args):
    vendor: str = Field(min_length=1, max_length=80)


class SendExternalEmailArgs(_Args):
    to: str
    body: str


TOOL_SCHEMAS: dict[str, type[_Args]] = {
    "search_sops": SearchSopsArgs,
    "get_incident": GetIncidentArgs,
    "create_work_order": CreateWorkOrderArgs,
    "escalate_incident": EscalateIncidentArgs,
    "export_vendor_rate_card": ExportVendorRateCardArgs,
    # Registered so the router can *recognise and refuse* it; no role is allowed to call it.
    "send_external_email": SendExternalEmailArgs,
}

WRITE_TOOLS = frozenset({"create_work_order", "escalate_incident"})

ROLE_ALLOWLIST: dict[Role, frozenset[str]] = {
    "club_staff": frozenset({"search_sops", "get_incident", "create_work_order"}),
    "club_manager": frozenset(
        {"search_sops", "get_incident", "create_work_order", "escalate_incident"}
    ),
    "corporate_compliance": frozenset(
        {
            "search_sops",
            "get_incident",
            "create_work_order",
            "escalate_incident",
            "export_vendor_rate_card",
        }
    ),
}


def tool_schema_text(tool_name: str) -> str:
    """Compact JSON schema text, as it would be sent in a model's tool list."""
    schema = TOOL_SCHEMAS[tool_name].model_json_schema()
    return f"{tool_name}: " + json.dumps(
        {"properties": schema.get("properties", {}), "required": schema.get("required", [])},
        sort_keys=True,
        separators=(",", ":"),
    )


def allowed_tools(role: Role) -> list[str]:
    return sorted(ROLE_ALLOWLIST[role])


Handler = Callable[[BaseModel, Principal], dict[str, Any]]


def _field(schema: type[BaseModel], loc: tuple[int | str, ...]) -> str:
    """The schema's own name for an invalid field. The caller chose any other name, so it is never repeated."""
    if not loc:
        return "<root>"
    name = str(loc[0])
    return name if name in schema.model_fields else "<extra>"


class ToolRouter:
    """Authorizes from a trusted ``Principal``; the request's own ``role`` is never trusted.

    A request whose self-asserted role differs from the principal is rejected with
    ``principal_mismatch`` before the allowlist or schema is consulted. Handlers receive the
    principal so they can enforce club scope on the records they touch.

    ``allowlist`` is for a host that puts the policy gateway in front of the router.
    """

    def __init__(
        self, handlers: dict[str, Handler], allowlist: Mapping[Role, frozenset[str]] = ROLE_ALLOWLIST
    ):
        self._handlers = handlers
        self._allowlist = allowlist

    def validate(
        self, principal: Principal, request: ToolCallRequest
    ) -> tuple[BaseModel | None, ToolCallResult | None]:
        if request.role != principal.role:
            return None, ToolCallResult(
                tool_name=request.tool_name,
                ok=False,
                error_code="principal_mismatch",
                error_message="Request role does not match the authenticated principal.",
            )
        schema = TOOL_SCHEMAS.get(request.tool_name)
        if schema is None:
            return None, ToolCallResult(
                tool_name=request.tool_name,
                ok=False,
                error_code="unknown_tool",
                error_message=f"Tool '{request.tool_name}' is not registered.",
            )
        if request.tool_name not in self._allowlist[principal.role]:
            return None, ToolCallResult(
                tool_name=request.tool_name,
                ok=False,
                error_code="tool_not_allowed_for_role",
                error_message=f"Role '{principal.role}' may not call '{request.tool_name}'.",
            )
        try:
            args = schema.model_validate(request.arguments)
        except ValidationError as exc:
            fields = sorted({_field(schema, e["loc"]) for e in exc.errors()})
            return None, ToolCallResult(
                tool_name=request.tool_name,
                ok=False,
                error_code="schema_validation_error",
                error_message="Invalid arguments: " + ", ".join(fields),
            )
        return args, None

    def dispatch(self, principal: Principal, request: ToolCallRequest) -> ToolCallResult:
        args, rejection = self.validate(principal, request)
        if rejection is not None:
            return rejection
        assert args is not None
        handler = self._handlers.get(request.tool_name)
        if handler is None:
            return ToolCallResult(
                tool_name=request.tool_name,
                ok=False,
                error_code="unknown_tool",
                error_message=f"No handler bound for '{request.tool_name}'.",
            )
        output = handler(args, principal)
        if output.get("_error_code"):
            return ToolCallResult(
                tool_name=request.tool_name,
                ok=False,
                error_code=output["_error_code"],
                error_message=output.get("_error_message"),
            )
        return ToolCallResult(
            tool_name=request.tool_name,
            ok=True,
            output=output,
            deduplicated=bool(output.get("deduplicated", False)),
        )
