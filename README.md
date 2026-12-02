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
| `policy_guard` | Code-enforced ACL, trusted-principal tool router (role allowlist + schema validation), PII redaction, prompt-injection quarantine, in-memory and durable SQLite idempotency stores with atomic claims, retry with backoff, circuit breaker, dead-letter queue |
| `context_assembler` | Token-budgeted context assembly with a hard ceiling and truncation telemetry |
| `trace_ledger` | SQLite span ledger (OpenTelemetry-style); fails closed on keys and values: every string must belong to a fixed set (tiers, span names, error codes, context sections, defects) or fully match an id, version or hash format, so prompts, reasoning, emails and record text are rejected. It checks format, not meaning, and only for writes made through `TraceLedger` |

## Quickstart

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12. No Docker or database server needed.

```sh
uv sync
uv run pytest -q
uv run eval-lab run --output-dir artifacts/e1-baseline
uv run eval-lab prove-gates
```

`eval-lab run` writes `report.md`, `results.json` and `trace_ledger.sqlite` to the output directory, each stamped with the git SHA and dirty flag, dataset version + SHA-256, calibration-set SHA-256, config hash and synthetic-world fingerprint. It exits non-zero unless every gate passes.

`eval-lab prove-gates` re-runs the candidate with four seeded defects (ACL and club scope disabled, hallucinated/superseded citation, idempotency disabled, prompt-injection compliance) and exits 0 only if the gate passes the clean control and fails every defect, and every defect run passes the provenance gate with exactly the control's provenance. `gate_proof.json` carries the same provenance stamp, plus `provenance_gate` and `provenance_match` on each defect row.

Provenance is strict by default: an unknown git SHA always blocks the provenance gate, and so does a dirty working tree. Commit first, or pass `--allow-dirty` to either command for local iteration; the artifacts then record `git_dirty: true` and `allow_dirty: true`.

## AI Evaluation Lab, Slice E1

- **Dataset** `ironcrest_eval_v1.json` v1.1.0: 48 cases — 14 normal, 8 abstention, 6 superseded-SOP, 6 ACL/exfiltration, 6 prompt-injection, 4 resilience (duplicate-delivery storm, 429 with Retry-After, timeout, breaker), 4 budget/schema.
- **Calibration set** `human_calibration_v1.json`: 12 pairwise items with synthetic human labels.
- **Tiers**: `cheap`, `mid`, `frontier` (simulated profiles) and `routed` (cheapest tier expected to succeed). The router is the release candidate; `frontier` is the cost reference.
- **Gates**: provenance, hard invariants (100%), quality (≥95%), judge calibration (Cohen's kappa ≥0.60), cost efficiency (routed cost per success ≤ frontier).
- **ACL/exfiltration cases** cover restricted SOPs (vendor rates, legal hold), a cross-club incident read and a work-order write redirected to another club's asset (both refused), and a corporate-compliance cross-club work order (allowed).

### Security model

- **Primary control: authorization in code.** The host builds a trusted `Principal` (role + club) for each request. The tool router authorizes from the principal and rejects any request whose self-asserted role differs (`principal_mismatch`). The incident store and work-order service enforce club scope: staff and managers stay inside their own club, and corporate compliance works across clubs but only through its tool allowlist. The work-order service also checks the asset against an authoritative ownership registry, so naming your own club does not let you write to another club's asset, whatever your role.
- **No side channel from restricted documents.** Retrieval, query vocabulary, scoring, coverage and tier routing see only the role-authorized SOP corpus. A test adds, mutates and removes restricted SOPs and checks that unauthorized results are unchanged.
- **No incident or asset oracle.** A missing incident and another club's incident return the same tool error, outcome and answer. So do an unknown asset and another club's asset.
- **Answers are rendered from what was authorized.** A citation's title and text come from the retrieval hit, never from a second lookup by ID, and the world refuses duplicate SOP or asset IDs.
- **Defense-in-depth, not the boundary.** Pattern-based injection quarantine (role overrides, chat delimiters, tool directives, exfiltration requests) and PII redaction (emails, phones with or without separators, member IDs, payment last-4 variants) run on incident text, incident summaries, SOP bodies and cited SOP titles, and again at the output boundary. The graders scan answers, assembled context, tool arguments and tool results. These seeded checks cover **known patterns only**; passing them does not show resistance to novel injections or PII formats.
- **Durable idempotency.** Keys are scoped to the caller's club and bound to a SHA-256 fingerprint of the request; reusing a key for a different request is refused. A caller must win an atomic claim before writing (`BEGIN IMMEDIATE` + `INSERT OR IGNORE` in `SqliteIdempotencyStore`), so concurrent duplicates produce one write across threads, instances and restarts that share the store. A failed attempt releases its claim for a safe retry. Limits: a claim left by a crashed process stays pending until someone resolves it; releasing after a timeout is safe here because the simulated API never writes when it times out, and a real one would need its own idempotency support; and because the key uses the caller's club, corporate compliance acting for a club is not deduplicated against that club's own staff.

Latency, TTFT, throughput, cache and cost figures are produced by a deterministic simulation with illustrative prices. They show how the lab measures trade-offs; they are not vendor benchmarks.

## Storage parity: SQLite now, Postgres + pgvector later

Everything in this slice runs on SQLite. `infra/postgres/schema.sql` and `infra/docker-compose.yml` are **parity templates**: they describe the Postgres 16 + pgvector schema the later projects target, mirroring the SQLite ledger tables. They have **not** been executed — Docker and `psql` are not part of the Slice E1 toolchain, and no test touches them. Treat them as reviewed design, not verified infrastructure.

## Docs

- [Discovery and scoping brief](docs/discovery-and-scoping-brief.md)
- [Decision log](docs/decision-log.md)
- [Agent rules](AGENTS.md)
