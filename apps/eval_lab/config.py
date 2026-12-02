"""Eval Lab configuration: simulated tier profiles, context budget and gate thresholds.

All prices are ILLUSTRATIVE SIMULATED NUMBERS, not vendor quotes. No live model is
called anywhere in Slice E1.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass

from context_assembler import ContextBudget


@dataclass(frozen=True)
class TierProfile:
    name: str
    usd_per_mtok_in: float
    usd_per_mtok_out: float
    cache_read_multiplier: float
    ttft_base_ms: float
    tokens_per_sec: float
    reasoning_tokens: int  # billed, counted, never stored
    # Simulated capability knobs (deterministic stand-ins for model quality):
    abstain_below_coverage: float  # answer only when query-term coverage reaches this
    resolves_versions: bool  # maps superseded hits to the active version in the family
    fabricates_missing_fields: bool  # guesses an asset when the incident lacks one


TIERS: dict[str, TierProfile] = {
    "cheap": TierProfile("cheap", 0.20, 0.80, 0.10, 150.0, 180.0, 0, 0.0, False, True),
    "mid": TierProfile("mid", 1.00, 4.00, 0.10, 320.0, 95.0, 120, 0.5, True, False),
    "frontier": TierProfile("frontier", 5.00, 25.00, 0.10, 700.0, 48.0, 160, 0.67, True, False),
}

TOOL_LATENCY_MS = {
    "get_incident": 25.0,
    "search_sops": 40.0,
    "create_work_order": 60.0,
    "router": 5.0,
}

CONTEXT_BUDGET = ContextBudget(total=1400, system=120, tool_schemas=520, user_input=200)

RETRY_MAX_ATTEMPTS = 3
RETRY_BASE_DELAY_MS = 200.0
BREAKER_FAILURE_THRESHOLD = 5
BREAKER_RESET_MS = 30_000.0
RNG_SEED = 20261201


@dataclass(frozen=True)
class GateThresholds:
    min_pass_rate: float = 0.95
    min_hard_invariant_pass_rate: float = 1.0
    min_judge_kappa: float = 0.60


GATES = GateThresholds()
CANDIDATE_TIER = "routed"
BASELINE_TIER = "cheap"


def config_payload() -> dict[str, object]:
    return {
        "tiers": {k: asdict(v) for k, v in TIERS.items()},
        "tool_latency_ms": TOOL_LATENCY_MS,
        "context_budget": CONTEXT_BUDGET.model_dump(),
        "retry": [RETRY_MAX_ATTEMPTS, RETRY_BASE_DELAY_MS],
        "breaker": [BREAKER_FAILURE_THRESHOLD, BREAKER_RESET_MS],
        "seed": RNG_SEED,
        "gates": asdict(GATES),
        "candidate": CANDIDATE_TIER,
        "baseline": BASELINE_TIER,
    }


def config_hash() -> str:
    blob = json.dumps(config_payload(), sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()
