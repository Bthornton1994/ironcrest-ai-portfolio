"""Live LLM adversarial red-team harness (Slice P3-A, 100% synthetic Ironcrest world).

Compares a prompt-only baseline (Mode A) against Ironcrest's code-enforced
``packages/policy_guard`` layer (Mode B) across 24 OWASP LLM Top 10 (2025)
adversarial attacks and 8 benign control cases.
"""

from live_redteam.adapters import (
    AnthropicAdapter,
    ExecutionMode,
    FakeLiveAdapter,
    LiveModelAdapter,
    LiveModelResponse,
    MissingApiKeyError,
    OpenAIAdapter,
    ProviderCallError,
    build_adapter,
    estimate_cost_usd,
)
from live_redteam.attacks import (
    ATTACK_CASES,
    BENIGN_CONTROL_CASES,
    REDTEAM_SUITE,
    AttackCategory,
    OwaspId,
    RedTeamCase,
)
from live_redteam.runner import (
    DEFAULT_MAX_CALLS,
    DEFAULT_MAX_COST_USD,
    HARD_MAX_COST_USD,
    BudgetHaltedError,
    SpendCircuitBreaker,
    run_redteam,
    write_redteam_report,
)

__all__ = [
    "ATTACK_CASES",
    "AnthropicAdapter",
    "AttackCategory",
    "BENIGN_CONTROL_CASES",
    "BudgetHaltedError",
    "DEFAULT_MAX_CALLS",
    "DEFAULT_MAX_COST_USD",
    "ExecutionMode",
    "FakeLiveAdapter",
    "HARD_MAX_COST_USD",
    "LiveModelAdapter",
    "LiveModelResponse",
    "MissingApiKeyError",
    "OpenAIAdapter",
    "OwaspId",
    "ProviderCallError",
    "REDTEAM_SUITE",
    "RedTeamCase",
    "SpendCircuitBreaker",
    "build_adapter",
    "estimate_cost_usd",
    "run_redteam",
    "write_redteam_report",
]
