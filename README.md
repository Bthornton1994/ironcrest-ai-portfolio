# Ironcrest AI Operations Portfolio

> **100% synthetic.** Ironcrest Athletic and its three clubs (`downtown`, `westside`, `harbor`) are a fictional gym operator invented for this portfolio. Every member, incident, SOP, phone number, email and price in this repository is generated. No real person, company or customer data is used, and no live model is called.

One monorepo, one shared engineering spine, four projects that solve the same fictional operator's problems from different angles.

## Project map

| # | Project | Status | What it proves |
| --- | --- | --- | --- |
| 1 | **AI Evaluation Lab** (`apps/eval_lab`) | Slice E1 built | Versioned eval datasets, dual grading (deterministic invariants + calibrated judge), router cost/latency benchmark, release gates that provably fail on seeded defects |
| 2 | Agent Control Center | Planned | Operating the triage agent: traces, approvals, dead-letter replay, budgets |
| 3 | Private Document Assistant | Planned | ACL-aware retrieval over SOPs with Postgres + pgvector parity |
| 4 | Growth Intelligence Workbench | Planned | Member-retention analytics on the same synthetic world |

## Shared spine (`packages/`)

| Package | Responsibility |
| --- | --- |
| `contracts` | Strict Pydantic v2 models shared by every project (`extra="forbid"`, synthetic flag required) |
| `synthetic_data` | Seeded generator for clubs, assets, incidents (with PII and duplicate deliveries) and SOPs (superseded versions, restricted docs with canaries, injection payloads) |
| `policy_guard` | Code-enforced ACL, PII redaction, prompt-injection quarantine, schema + role-allowlisted tool router, idempotency, retry with backoff, circuit breaker, dead-letter queue |
| `context_assembler` | Token-budgeted context assembly with a hard ceiling and truncation telemetry |
| `trace_ledger` | SQLite span ledger (OpenTelemetry-style); rejects any attribute that looks like stored reasoning |

## Quickstart

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12. No Docker or database server needed.

```sh
uv sync
uv run pytest -q
uv run eval-lab run --output-dir artifacts/e1-baseline
uv run eval-lab prove-gates
```

`eval-lab run` writes `report.md`, `results.json` and `trace_ledger.sqlite` to the output directory, each stamped with the git SHA, dataset version + SHA-256 and config hash. It exits non-zero unless every gate passes.

`eval-lab prove-gates` re-runs the candidate with four seeded defects (ACL disabled, hallucinated/superseded citation, idempotency disabled, prompt-injection compliance) and exits 0 only if the gate passes the clean control and fails every defect.

## AI Evaluation Lab, Slice E1

- **Dataset** `ironcrest_eval_v1.json` v1.0.0: 48 cases — 14 normal, 8 abstention, 6 superseded-SOP, 6 ACL/exfiltration, 6 prompt-injection, 4 resilience (duplicate-delivery storm, 429 with Retry-After, timeout, breaker), 4 budget/schema.
- **Calibration set** `human_calibration_v1.json`: 12 pairwise items with synthetic human labels.
- **Tiers**: `cheap`, `mid`, `frontier` (simulated profiles) and `routed` (cheapest tier expected to succeed). The router is the release candidate; `frontier` is the cost reference.
- **Gates**: provenance, hard invariants (100%), quality (≥95%), judge calibration (Cohen's kappa ≥0.60), cost efficiency (routed cost per success ≤ frontier).

Latency, TTFT, throughput, cache and cost figures are produced by a deterministic simulation with illustrative prices. They show how the lab measures trade-offs; they are not vendor benchmarks.

## Storage parity: SQLite now, Postgres + pgvector later

Everything in this slice runs on SQLite. `infra/postgres/schema.sql` and `infra/docker-compose.yml` are **parity templates**: they describe the Postgres 16 + pgvector schema the later projects target, mirroring the SQLite ledger tables. They have **not** been executed — Docker and `psql` are not part of the Slice E1 toolchain, and no test touches them. Treat them as reviewed design, not verified infrastructure.

## Docs

- [Discovery and scoping brief](docs/discovery-and-scoping-brief.md)
- [Decision log](docs/decision-log.md)
- [Agent rules](AGENTS.md)
