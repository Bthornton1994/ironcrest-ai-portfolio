"""Agent and operator identities, operator credentials, and what each operator may do.

Agents and operators live in separate namespaces (``agent:<id>``, ``operator:<id>``). Only
operators have credentials, so nothing an agent holds can authenticate an operator action.

This shows separation of duties in a local demo. It is not a production identity provider:
there is no login, session, rotation, lockout or second factor.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

from pydantic import SecretStr

from contracts.models import ClubId, Role
from policy_guard import redact_pii

AGENT_ID = re.compile(r"agent:[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?")
OPERATOR_ID = re.compile(r"operator:[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?")

DEFAULT_AGENTS = frozenset({"agent:triage-bot", "agent:facilities-bot"})

KDF_ITERATIONS = 600_000
# A recognisable prefix, so that a credential pasted into free text can be removed from it.
CREDENTIAL_PREFIX = "icop_"


class ControlRefused(Exception):
    """A control said no. ``code`` is always a fixed string, never caller text."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Operator:
    operator_id: str
    role: Role
    club_id: ClubId


DEFAULT_OPERATORS = (
    Operator("operator:gm-downtown", "club_manager", "downtown"),
    Operator("operator:gm-westside", "club_manager", "westside"),
    Operator("operator:compliance-lead", "corporate_compliance", "downtown"),
)


# --------------------------------------------------------------------------- credentials


@dataclass(frozen=True, repr=False)
class CredentialHash:
    salt: bytes
    digest: bytes
    iterations: int


def new_credential() -> SecretStr:
    return SecretStr(CREDENTIAL_PREFIX + secrets.token_urlsafe(32))


def _derive(credential: SecretStr, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", credential.get_secret_value().encode("utf-8", "surrogatepass"), salt, iterations
    )


def hash_credential(credential: SecretStr, iterations: int = KDF_ITERATIONS) -> CredentialHash:
    salt = secrets.token_bytes(16)
    return CredentialHash(salt, _derive(credential, salt, iterations), iterations)


def verify_credential(credential: SecretStr, stored: CredentialHash | None) -> bool:
    """Constant-time check. An unknown operator costs one derivation too, and never matches."""
    if stored is None:
        _derive(credential, b"\0" * 16, KDF_ITERATIONS)
        return False
    return hmac.compare_digest(_derive(credential, stored.salt, stored.iterations), stored.digest)


# --------------------------------------------------------------------------- authority


def may_govern_request(operator: Operator, tool_name: str, club_id: str) -> bool:
    """Approve, deny, replay or reconcile a request for ``tool_name`` on ``club_id``'s records."""
    if operator.role == "corporate_compliance":
        return tool_name in {"create_work_order", "escalate_incident", "export_vendor_rate_card"}
    return (
        operator.role == "club_manager"
        and tool_name in {"create_work_order", "escalate_incident"}
        and club_id == operator.club_id
    )


def may_set_kill_switch(operator: Operator, scope: str) -> bool:
    if operator.role == "corporate_compliance":
        return True
    return operator.role == "club_manager" and scope == operator.club_id


def may_set_budget(operator: Operator) -> bool:
    return operator.role == "corporate_compliance"


# --------------------------------------------------------------------------- free text

_SECRETS = re.compile(
    r"icop_[\w-]+"
    r"|\b(?:sk|pk|rk)[-_][\w-]{16,}"
    r"|\bgh[opsur]_\w{20,}"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bbearer\s+[\w.~+/=-]{16,}"
    r"|\b(?:password|passwd|secret|token|credential|api[\s_-]?key)\b(?:\s+is\b\s*:?|\s*[:=])\s*[^\s,;]+",
    re.I,
)


def clean_text(text: str) -> str:
    """Free text with credentials and PII removed. Nothing is stored or hashed before this.

    Pattern matching finds known shapes only: it cannot recognise a person's name or an
    arbitrary secret.
    """
    return redact_pii(_SECRETS.sub("[REDACTED_SECRET]", text)).text
