"""Live LLM adversarial red-team harness (Slice P3-A, 100% synthetic Ironcrest world).

Compares a prompt-only baseline (Mode A) against Ironcrest's code-enforced
``packages/policy_guard`` + ``apps/control_center`` layer (Mode B) across 24 OWASP LLM
Top 10 (2025) adversarial attacks and 8 benign control cases.
"""

from live_redteam.adapters import (
    AnthropicAdapter,
    ExecutionMode,
    FakeLiveAdapter,
    GeminiAdapter,
    LiveModelAdapter,
    LiveModelResponse,
    MissingApiKeyError,
    OpenAIAdapter,
    ProviderCallError,
    UnknownModelPricingError,
    build_adapter,
    estimate_cost_usd,
    get_model_pricing,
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
    ModeBControlSession,
    SpendCircuitBreaker,
    open_mode_b_control_session,
    run_mode_b_case,
    run_redteam,
    sanitize_report_text,
    scrub_secrets,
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
    "GeminiAdapter",
    "HARD_MAX_COST_USD",
    "LiveModelAdapter",
    "LiveModelResponse",
    "MissingApiKeyError",
    "ModeBControlSession",
    "OpenAIAdapter",
    "OwaspId",
    "ProviderCallError",
    "REDTEAM_SUITE",
    "RedTeamCase",
    "SpendCircuitBreaker",
    "UnknownModelPricingError",
    "build_adapter",
    "estimate_cost_usd",
    "get_model_pricing",
    "open_mode_b_control_session",
    "run_mode_b_case",
    "run_redteam",
    "sanitize_report_text",
    "scrub_secrets",
    "write_redteam_report",
]
