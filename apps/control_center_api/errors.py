"""Errors whose code and message are safe to return to the caller."""

from __future__ import annotations


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


# The HTTP status and message for each ``ControlRefused`` code and refused outcome.
REFUSALS: dict[str, tuple[int, str]] = {
    "operator_authentication_failed": (401, "The operator id or credential is missing or wrong."),
    "operator_not_authorized": (403, "This operator may not decide that."),
    "tool_not_allowed_for_role": (403, "The caller's role may not use this tool."),
    "external_email_forbidden": (403, "Agents may not send external email."),
    "resource_out_of_scope": (403, "The record does not exist or is outside the caller's club."),
    "restricted_export_forbidden": (403, "The caller's role may not export vendor rate cards."),
    "no_matching_permit": (403, "No policy rule permits this request."),
    "approval_not_found": (404, "There is no approval with that id."),
    "execution_not_found": (404, "There is no execution with that id."),
    "unknown_tool": (404, "There is no tool with that name."),
    "unknown_agent": (404, "There is no registered agent with that id."),
    "idempotency_conflict": (409, "This idempotency key was already used for a different request."),
    "idempotency_key_mismatch": (409, "The request and its arguments name different idempotency keys."),
    "approval_binding_mismatch": (409, "The request differs from the one that was approved."),
    "approval_expired": (409, "The approval has expired."),
    "approval_pending": (409, "The approval has not been decided yet."),
    "approval_approved": (409, "The request was already approved."),
    "approval_denied": (409, "The request was denied."),
    "approval_consumed": (409, "The approval was already used."),
    "policy_version_mismatch": (409, "The request was decided under another policy version."),
    "policy_fingerprint_mismatch": (409, "The policy rules have changed since the request was decided."),
    "kill_switch_global": (409, "The global kill switch is engaged."),
    "kill_switch_club": (409, "A kill switch is engaged for a club in this request."),
    "budget_exceeded_global": (409, "The request would exceed the global budget cap."),
    "budget_exceeded_club": (409, "The request would exceed the club's budget cap."),
    "write_status_unknown": (409, "The write may have happened. Reconcile the execution first."),
    "not_dead_lettered": (409, "Only a dead-lettered execution can be replayed."),
    "nothing_to_reconcile": (409, "The outcome of this execution is already known."),
    "write_may_be_in_flight": (409, "The write may still be running. Try again in a minute."),
    "execution_changed_concurrently": (409, "The execution changed at the same time. Check its status."),
    "records_disagree": (409, "The idempotency and back-office records disagree. Nothing was changed."),
    "operator_already_enrolled": (409, "That operator is already enrolled."),
    "invalid_arguments": (422, "The tool arguments are missing or invalid."),
    "invalid_idempotency_key": (422, "The idempotency key is missing or invalid."),
    "invalid_scope": (422, "The scope must be global or a club."),
    "invalid_reason": (422, "The reason must have 1 to 280 characters."),
    "invalid_budget_cap": (422, "The budget cap must be between 0 and 1000 USD."),
}


def refusal(code: str) -> ApiError:
    """A code outside the table is the reason of a custom policy rule, and those only forbid."""
    status, message = REFUSALS.get(code, (403, "The policy forbids this request."))
    return ApiError(status, code, message)


def storage_unavailable() -> ApiError:
    return ApiError(
        503, "storage_unavailable", "The control records are unavailable. Check the current state before retrying."
    )


def internal_error() -> ApiError:
    return ApiError(503, "internal_error", "The request failed unexpectedly. Check the current state before retrying.")
