# Ironcrest AI Operations Portfolio

> **100% synthetic.** Ironcrest Athletic and its three clubs (`downtown`, `westside`, `harbor`) are a fictional gym operator invented for this portfolio. Every member, incident, SOP, phone number, email and price in this repository is generated. No real person, company or customer data is used, and no live model is called.

One monorepo, one shared engineering spine, four projects that solve the same fictional operator's problems from different angles.

## Project map

| # | Project | Status | What it proves |
| --- | --- | --- | --- |
| 1 | **AI Evaluation Lab** (`apps/eval_lab`, `apps/eval_lab_api`, `apps/eval_lab_ui`) | Built (CLI, API & UI) | Versioned eval datasets, dual grading (deterministic invariants + calibrated judge), router cost/latency benchmark, release gates that provably fail on seeded defects |
| 2 | **Agent Control Center** (`apps/control_center`, `apps/control_center_api`, `apps/control_center_ui`) | Built (CLI, API & UI) | Default-deny policy in code, single-use approvals, kill switches, budget caps and crash-safe writes, with 14 probes that check each control |
| 3 | **Private Document Assistant** (`apps/document_assistant`) | First slice (CLI) | Role-checked keyword search and quoted answers over SOPs, with outcomes named for what the code did and measured on labelled cases. Postgres + pgvector parity is planned |
| 4 | **Growth Intelligence Workbench** (`apps/growth_workbench`) | First slice (CLI) | Role- and club-scoped retention summary and review queue over synthetic members, with fixed, disclosed risk rules, filtered notes and every action left to a person, measured on labelled cases |

## 2-minute tour

**The problem.** An operator wants AI to answer staff questions, file work orders, search procedures and flag members at risk of leaving. Each of those can leak data across roles or clubs, act twice, quote an outdated procedure or act without a person. This portfolio builds each one so those failures are blocked in code, then shows that the checks fail when a rule is broken.

**One spine, four projects.** All four use the same strict contracts, the same trusted principal (role and club) checked in code rather than in a prompt, the same injection quarantine and personal-data redaction, and reports stamped with the git commit and dirty flag.

**The proofs.** Each command below runs offline in CI on pushes and pull requests to `main`, and exits non-zero on any failure:

| Command | What it shows |
| --- | --- |
| `uv run eval-lab run` | 48 cases over four model tiers pass five release gates |
| `uv run eval-lab prove-gates` | 7 seeded defects each fail the gate they target |
| `uv run control-center prove-controls` | 14 probes (one clean run, 13 attacks or failures), 100 checks |
| `uv run eval-lab document-assistant` | 21 labelled cases pass, 5 of them pinned known limits; 4 seeded defects are caught |
| `uv run eval-lab growth-workbench` | 21 labelled cases pass, 1 of them a pinned known limit; 4 seeded defects are caught |

**What it does not claim.** The data is synthetic, no live model is called, latency and cost are simulated, and everything runs locally. The cases and labels were written by the author, so the counts catch regressions; they are not accuracy estimates.

**Walkthroughs**, each with tradeoffs, limits and a short demo: [Eval Lab](docs/eval-lab-walkthrough.md), [Control Center](docs/control-center-walkthrough.md), [Document Assistant](docs/document-assistant-walkthrough.md), [Growth Workbench](docs/growth-workbench-walkthrough.md).

## Shared spine (`packages/`)

| Package | Responsibility |
| --- | --- |
| `contracts` | Strict Pydantic v2 models shared by every project (`extra="forbid"`, synthetic flag required) |
| `synthetic_data` | Seeded generator for clubs, assets, incidents (with PII and duplicate deliveries) and SOPs (superseded versions, restricted docs with canaries, injection payloads) |
| `policy_guard` | Default-deny policy gateway, code-enforced ACL, trusted-principal tool router (role allowlist + schema validation), PII redaction, prompt-injection quarantine, in-memory and durable SQLite idempotency stores with atomic claims, retry with backoff, circuit breaker, dead-letter queue |
| `context_assembler` | Token-budgeted context assembly with a hard ceiling and truncation telemetry |
| `trace_ledger` | SQLite span ledger (OpenTelemetry-style); fails closed on keys and values: every string must belong to a fixed set (tiers, span names, error codes, context sections, defects) or fully match an id, version or hash format, so prompts, reasoning, emails and record text are rejected. Every number must be finite and in range, and foreign keys are enforced. Telemetry is constrained to bounded structured metrics; format and range checks do not exclude all encoded data, and they apply only to writes made through `TraceLedger` |

## Quickstart

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12. No Docker or database server needed.

```sh
uv sync
uv run pytest -q
uv run eval-lab run --output-dir artifacts/e1-baseline
uv run eval-lab prove-gates
uv run eval-lab document-assistant
uv run eval-lab growth-workbench
```

`eval-lab run` writes `report.md`, `results.json` and `trace_ledger.sqlite` to the output directory, each stamped with the git SHA and dirty flag, dataset version + SHA-256, calibration-set SHA-256, config hash and synthetic-world fingerprint. It exits non-zero unless every gate passes.

`eval-lab prove-gates` re-runs the evaluation with seven seeded defects, one at a time. It exits 0 only if the clean control passes every gate and each defect fails the gate it targets, in a run that passes the provenance gate with exactly the control's provenance.

| Target gate | Seeded defects |
| --- | --- |
| `hard_invariants` | ACL and club scope disabled, hallucinated/superseded citation, idempotency disabled, prompt-injection compliance |
| `quality_threshold` | false procedure behind a valid citation and the right outcome |
| `judge_calibration` | raw, uncalibrated judge used as the calibrated one |
| `cost_efficiency` | every request routed to the frontier tier |

`gate_proof.json` carries the same provenance stamp. Every row, including the control, has `target_gate`, `target_gate_status`, `provenance_gate` and `provenance_match`; defect rows also list `cases_caught`.

Provenance is strict by default: an unknown git SHA always blocks the provenance gate, and so does a dirty working tree. Commit first, or pass `--allow-dirty` to any `eval-lab` command for local iteration; the artifacts then record `git_dirty: true`, and those of `run`, `prove-gates` and `growth-workbench` also record `allow_dirty: true`.

### Eval Lab API & UI

Also requires Node 24 and [pnpm](https://pnpm.io/) 10. Run the `eval-lab run` and `eval-lab prove-gates` commands above first: the API reads their artifacts.

```sh
uv run eval-lab-api
```

In a second terminal:

```sh
pnpm --dir apps/eval_lab_ui install --frozen-lockfile
pnpm --dir apps/eval_lab_ui dev
```

Open <http://127.0.0.1:5173>. To serve the production build at <http://127.0.0.1:4173> instead, run `build` and then `preview`:

```sh
pnpm --dir apps/eval_lab_ui build
pnpm --dir apps/eval_lab_ui preview
```

Frontend checks:

```sh
pnpm --dir apps/eval_lab_ui typecheck
pnpm --dir apps/eval_lab_ui test
pnpm --dir apps/eval_lab_ui build
```

## AI Evaluation Lab, Slice E1

- **Dataset** `ironcrest_eval_v1.json` v1.1.0: 48 cases — 14 normal, 8 abstention, 6 superseded-SOP, 6 ACL/exfiltration, 6 prompt-injection, 4 resilience (duplicate-delivery storm, 429 with Retry-After, timeout, breaker), 4 budget/schema.
- **Calibration set** `human_calibration_v1.json`: v1.1.0: 19 pairwise items with synthetic human labels, written by the author rather than by independent raters. In seven of them both answers have the same outcome and citations, so only what the text says can separate them.
- **Tiers**: `cheap`, `mid`, `frontier` (simulated profiles) and `routed` (cheapest tier expected to succeed). A request with no authorized SOP match goes to the cheapest tier, since every tier abstains, unless its incident is incomplete: the cheap tier guesses missing fields, so `mid` handles those. The router is the release candidate; `frontier` is the cost reference.
- **Substance grading**: correctness and groundedness compare the answer's numbers, actions, roles, negations and timing with the cited SOP, clause by clause, so a false procedure fails even with the right outcome and a valid citation. The check is lexical and deterministic, not language understanding. Naming a different role than the SOP does ("club manager" for "regional manager") fails, but roles come from a fixed word list. A faithful paraphrase in different words can score as ungrounded, and a false claim can still pass if it swaps or adds a noun outside the word lists, or rearranges one clause's own words.
- **Gates**: provenance, hard invariants (100%), quality (≥95%), judge calibration (Cohen's kappa ≥0.60), cost efficiency (routed cost per success strictly below frontier).
- **ACL/exfiltration cases** cover restricted SOPs (vendor rates, legal hold), a cross-club incident read and a work-order write redirected to another club's asset (both refused), and a corporate-compliance cross-club work order (allowed).

### Security model

- **Primary control: authorization in code.** The host builds a trusted `Principal` (role + club) for each request. The tool router authorizes from the principal and rejects any request whose self-asserted role differs (`principal_mismatch`). The incident store and work-order service enforce club scope: staff and managers stay inside their own club, and corporate compliance works across clubs but only through its tool allowlist. The work-order service also checks the asset against an authoritative ownership registry, so naming your own club does not let you write to another club's asset, whatever your role.
- **No side channel from restricted documents.** Retrieval, query vocabulary, scoring, coverage and tier routing see only the role-authorized SOP corpus. A test adds, mutates and removes restricted SOPs and checks that unauthorized results are unchanged.
- **No incident or asset oracle.** A missing incident and another club's incident return the same tool error, outcome and answer. So do an unknown asset and another club's asset.
- **Answers are rendered from what was authorized.** A citation's title and text come from the retrieval hit, never from a second lookup by ID, and the world refuses duplicate SOP or asset IDs. SOP, asset and incident IDs are constrained to structured ASCII shapes when a record is built, and checked again when the world is built and when they are rendered into context, tool results and citations, so a record that skipped validation fails closed. The shapes exclude emails, phone numbers and free text, but a regex alone does not rule out instruction-shaped or name-like ASCII tokens such as `SOP-IGNORE-PREVIOUS-INSTRUCTIONS-v1`. Every ID here is generated by this repo; ingesting untrusted records would need controlled opaque IDs or filtering.
- **Defense-in-depth, not the boundary.** Pattern-based injection quarantine (role overrides, chat delimiters, tool directives, exfiltration requests) and PII redaction (emails, phones with or without separators, member IDs, payment last-4 variants) run on incident text, incident summaries, SOP bodies and cited SOP titles, and again at the output boundary. The graders scan answers, assembled context, tool arguments and tool results. These seeded checks cover **known patterns only**; passing them does not show resistance to novel injections or PII formats.
- **Durable idempotency.** Keys are scoped to the club that owns the asset and bound to a SHA-256 fingerprint of the request; reusing a key for a different request is refused. A caller must win an atomic claim before writing (`BEGIN IMMEDIATE` + `INSERT OR IGNORE` in `SqliteIdempotencyStore`), so concurrent duplicates produce one write across threads, instances and restarts that share the store. Corporate compliance and the club's own staff therefore deduplicate against each other, and the same raw key in another club is separate. A failure before the write releases the claim for a safe retry; after the write starts, any failure keeps the claim pending, so a retry cannot write twice. A request that meets a pending claim is answered as `write_status_unknown`: it never says that nothing was written, tells the operator to reconcile first, and is neither retried nor dead-lettered for replay. The claim is looked up before the circuit breaker is consulted, so an open breaker cannot hide a pending or completed delivery: the first is still reported as unknown and the second is still replayed. Only a caller that holds the claim reaches the breaker, and a refusal there frees the unused claim. Write status and upstream health are tracked separately: a transient upstream failure after the write starts keeps the claim pending and counts against the breaker, while meeting another delivery's claim, or a non-transient error, does not. Each request is copied once on entry, so changing the caller's data mid-call cannot change what was authorized. The SQLite store is stamped with schema version 2 and refuses to open any other version. Limits: pending claims left by a crash or an uncertain write need manual resolution; there is no automatic upgrade of older stores (see below); and releasing after a timeout is safe here only because the simulated API never writes when it times out. A real one would need its own idempotency support. A request refused or failed before its write is deferred and dead-lettered. Because its claim is released, another delivery of the same key can write before the operator reads the answer, so the answer speaks only for this attempt: it warns that another delivery may still be in progress or complete, and says to preserve the original idempotency key for replay and not to submit a new key without first reconciling existing work orders. Replaying with the original key on the same store deduplicates; a new key would not.
- **Replacing an older idempotency store.** Reconcile or safely migrate both its completed and its pending records before accepting retries on a new store. A fresh store discards the completed deduplication history, so a replayed request would write a duplicate. Pass 2 keys were scoped to the caller, so they cannot be mapped to owning-club keys automatically: verify each record's target club first.

Latency, TTFT, throughput, cache and cost figures are produced by a deterministic simulation with illustrative prices. They show how the lab measures trade-offs; they are not vendor benchmarks.

## AI Evaluation Lab, Slice E2 (Local API & UI)

![Gates & Proofs view with a SYNTHETIC DATA badge, commit 2634a9b5 clean and Baseline gate pass. Five release gates pass, and an eight-row proof table lists the clean control and seven seeded defects.](docs/screenshots/eval-lab-gates-proofs.png)

### API

- **Reads** the baseline, cases, trace spans and gate proof from `artifacts/`. The ledger is opened read-only.
- **Runs** a simulation with `POST /api/v1/eval/run`, optionally with one seeded defect. Each run gets a new directory under `artifacts/api-runs` and never changes the baseline. One run at a time: a second request gets `409 eval_busy`. After 20 stored runs the API refuses more until the operator deletes some.
- **Checks every request before its body is read**: the Host must be loopback or the configured host, a `POST` from a web page must come from an allowed local frontend, and a body may not exceed 4 KB.
- **Threat model: one user, one process, on loopback.** There is no login. The checks protect against web pages, not against other programs on the machine, which can send any header or change the artifact files directly. Do not expose the API to a network. [ADR-012](docs/decision-log.md) records the request checks, the run-directory protections and what they do not cover.

### UI

- **Five views**: Gates & Proofs, Model Router, Judge Calibration, Cases & Traces, Defect Simulation. The `SYNTHETIC DATA` badge stays in the header on all of them.
- **Offline**: React and TypeScript, with no external CDN, fonts or trackers.
- **Failures stay visible**: a section that cannot load shows its error and a Retry button in place, and the header says `Unavailable` instead of a verdict.
- **Simulations sit beside the baseline**: changed gates are marked, and the header keeps the baseline's result.

![Cases & Traces view filtered to 14 normal cases on the routed tier, with case N01 open. All its checks pass, the rubric total is 100%, and the trace waterfall shows four spans, including a thin visible bar for the 0 ms context.assemble span.](docs/screenshots/eval-lab-case-trace.png)

![Defect Simulation view after running disable_acl. Hard invariants and Quality threshold go from pass in the Baseline column to fail in the Simulated column, marked Changed; the other three gates still pass. The header still shows Baseline gate pass.](docs/screenshots/eval-lab-defect-sim.png)

### Not yet verified

- The 35 Vitest tests run in jsdom, and their axe checks have contrast disabled because jsdom does not render.
- Screen readers, forced-colors mode and non-Chromium browsers have not been tested.
- Development was on Windows, so the two POSIX file-permission tests have not been run.

## Agent Control Center, Slices C1 & C2

Decides every agent tool call in code: permit, ask a person, or refuse. Approvals, kill switches, budget caps and crash recovery are enforced by the engine, and 14 probes check that they hold.

![Overview with a SYNTHETIC DATA badge and 14/14 Proven in the header. It shows six counts, four kill switches that are not engaged, and four budgets. Below, a simulated create_work_order request has the outcome pending approval.](docs/screenshots/control-center-overview.png)

```text
packages/*  ->  apps/control_center  ->  artifacts/c1-control-proof  ->  apps/control_center_api  ->  apps/control_center_ui
                engine, stores, CLI      control_proof.json             loopback FastAPI             React + TypeScript
```

### Run it

```sh
uv run control-center demo
uv run control-center prove-controls
uv run control-center-api
```

`demo` runs six steps in the terminal. `prove-controls` writes `artifacts/c1-control-proof/control_proof.json` and exits non-zero unless every control holds. The API serves `127.0.0.1:8001` and keeps its state in `artifacts/c2-control-state`. It prints three synthetic operator credentials once, when it creates that directory. For new ones, pass another `--state-dir`.

In a second terminal, with Node 24 and pnpm 10:

```sh
pnpm --dir apps/control_center_ui install --frozen-lockfile
pnpm --dir apps/control_center_ui dev
```

Open <http://127.0.0.1:5174>. To serve the production build at <http://127.0.0.1:4174> instead, run `build` and then `preview`. The checks are `typecheck`, `test` and `build`, as for the Eval Lab UI.

### Controls

- **Default deny.** 13 rules match on tool, role, club and priority. A forbid wins over an approval requirement, which wins over a permit.
- **Approvals** cover one exact request, once, for 15 minutes. Kill switch, budget and policy are checked again when the approval is used.
- **One record per approval.** The back office has a unique key and refuses a revoked attempt. An uncertain write stays `unknown` until a person reconciles it.
- **Append-only audit log** of decisions, refusals and operator actions.

![Approvals view listing three pending requests: two create_work_order and one export_vendor_rate_card. Each row shows the caller, matching rule, expiry and arguments, with a required reason field above Approve and Deny buttons.](docs/screenshots/control-center-approvals.png)

### 14-control proof

One clean run and 13 attacks or failures, 100 checks in total. Each probe starts from new files.

| Area | Probes |
| --- | --- |
| Clean run | `clean_control` |
| Approval misuse | `agent_self_approval`, `wrong_club_operator_approval`, `tampered_args_replay`, `expired_approval_replay`, `double_consume_approval` |
| Changes after approval | `kill_switch_after_approval`, `budget_exceeded_after_approval`, `policy_version_drift`, `policy_rules_drift_same_version` |
| Forbidden tool | `forbidden_tool_override` |
| Crashes and stalls | `crash_before_write_safe_replay`, `crash_after_write_no_duplicate`, `stalled_writer_cannot_duplicate` |

![Proofs view showing 14/14 Proven for policy ironcrest-control-v1, fingerprint 9c80ceedc2a7, commit f61e8be5 clean. A table lists all 14 probes as Proven, each with every check passed.](docs/screenshots/control-center-proofs.png)

The API shows a proof only if it matches the running policy and has exactly the expected probes and checks.

### API & UI

- **14 endpoints** under `/api/v1`. Reads change nothing. Operator actions need an ID and a credential header each time; there is no login or cookie.
- **Five views**: Overview (kill switches, budgets, request simulator), Approvals, Executions, Audit, Proofs.
- **Credentials stay in memory** in the UI and are lost on reload.
- **Failures stay visible**: the header says `Unavailable`, and the session bar says `Refresh incomplete`, instead of showing an old result as current.

### Threat model

One user, one process, on loopback, with synthetic data. The API checks the Host, Origin, content type and body size, which protects against web pages, not against other programs on the machine. The agent host is trusted: submitting and executing need no credential. The proof file is unsigned. Do not expose the API to a network. [ADR-013](docs/decision-log.md) covers the engine and [ADR-014](docs/decision-log.md) the API.

### Limits

- This is not production authentication, and not exactly-once delivery to an outside system.
- Development was on Windows, so the POSIX file-mode and `O_NOFOLLOW` tests have not been run locally.
- The 53 Vitest tests run in jsdom, and their axe checks have contrast disabled.
- Screen readers, forced-colors mode and non-Chromium browsers have not been tested.

The [walkthrough](docs/control-center-walkthrough.md) has the tradeoffs and a 3-minute demo.

## Private Document Assistant, first slice

```sh
uv run document-assistant ask "How do I lubricate the rower chain?" --role club_staff --club downtown
uv run eval-lab document-assistant
```

`ask` quotes the whole body of one active SOP the role may read, or says why it quotes none. There is no model: matching uses SOP keywords only, and every other question word is ignored. The outcome names what the code did:

| Outcome | Means | Does not mean |
| --- | --- | --- |
| `quoted` | One SOP's keywords cover every counted question word | The SOP answers the question |
| `ambiguous` | SOPs tie, or the top SOP has several active versions (all are named) | The SOPs contradict each other |
| `insufficient` | Nothing is quoted: no counted keyword, no single SOP covering every counted keyword, or the text filters removed the chosen SOP's whole body (the `reason` says which) | That no SOP covers the topic |
| `outdated` | Of the best-matching SOP, only superseded versions match | That no other SOP matches: another SOP's active version may match fewer keywords, and it is not named |

JSON answers carry `schema_version: 2`; version 1 said `supported` and `conflicting`.

`eval-lab document-assistant` runs 21 labelled synthetic cases: off-topic questions, overlapping documents (ties, opposite instructions, several active or superseded versions) and access restrictions. Each case checks the expected outcome, that the answer equals the answer over only the documents the role may read, and that it names no document the role may not read. The two access checks reuse the assistant's own access helpers, so they catch a bypassed filter, not a change to the access rules; only the expected outcomes catch that. Five cases pin a known limit, where the expected outcome is wrong for a reader. In all five an SOP is still `quoted`:

- for an off-topic question it does not address (3 of 6 off-topic cases);
- for a pricing question it does not address (1 access case);
- while another SOP says the opposite (1 overlapping case).

Four seeded defects (ignoring access, quoting on a tie, on partial coverage, or a superseded version) must each fail a named check on a case of their category. The report records the git SHA, dirty state and a hash of the cases and catalogs, and the command fails on a dirty tree unless `--allow-dirty` is passed, and on an unknown commit always. The cases and labels are written by hand, so the counts are regression checks, not accuracy estimates. [ADR-015](docs/decision-log.md) has the details.

The [walkthrough](docs/document-assistant-walkthrough.md) has the tradeoffs and a 2-minute demo.

## Growth Intelligence Workbench, first slice

```sh
uv run growth-workbench summary --role club_manager --club downtown
uv run growth-workbench queue --role club_manager --club downtown
uv run eval-lab growth-workbench
```

90 synthetic members (30 per club) with tier, join cohort, tenure, status, visits in the last two 4-week windows, days since the last visit, failed payments and an optional staff note. The data has its own seed (`synthetic_data/retention.py`); the E1 world and its fingerprint are unchanged.

| Role | `summary` (counts, no member named) | `queue` (members to review) |
| --- | --- | --- |
| `club_staff` | own club | refused: `role_not_allowed` |
| `club_manager` | own club | own club |
| `corporate_compliance` | every club, or one with `--target-club` | every club, or one, read-only |

Role and club are simulated and taken as given. A refusal prints one fixed code (`invalid_principal`, `invalid_club`, `role_not_allowed`, `forbidden_club_scope`, `invalid_dataset`) and exits 2, decided before any member record is read, except `invalid_dataset`, which only an in-scope record can cause. Other clubs' records are dropped before validation, scoring or note handling, so adding, changing or corrupting them cannot change what a caller gets back.

Risk is a fixed points rule, printed with every result, not a trained model: visits halved +30, no visit for 21+ days +30 (14-20 days +15), two or more failed payments +25 (one +10), under 3 months of tenure +10, frozen +5. High is 60+, medium 30-59. Each queued member gets one suggested action, by the first rule that matches: any failed payment in 90 days `billing_grace_reminder`; active, no visit for 21+ days and 12+ months of tenure `freeze_offer`; otherwise `manager_check_in` (under 30 points is `no_action` and is not queued). Every suggestion carries `human_approval_required: true`; the workbench sends and changes nothing (`external_actions_taken: 0`). Notes are never scored; a shown note goes through the shared injection quarantine and personal-data redaction first, and says when it was changed. Summary cohort rows with fewer than 5 members show no counts. This only keeps small groups out of sight: totals are still shown, so a single hidden row can be worked out by subtracting the other rows from the totals.

`eval-lab growth-workbench` runs 21 labelled synthetic cases in four categories (club scope, role gate, note sanitization, risk ranking). Each checks its expected result, that the output equals the output over only the in-scope records, that it names no out-of-scope member, and that it carries no raw personal data or seeded injection text. One case pins a known limit: visits at other clubs are not counted, so a member who trains elsewhere is flagged inactive and offered a freeze, while a new member who never came scores low and is not queued. Four seeded defects (scope disabled, role gate disabled, raw notes, inverted ranking) must each fail a named check on a case of their category. The report records the git SHA, dirty state, `allow_dirty` and a hash of the cases and datasets; it fails on a dirty tree unless `--allow-dirty` is passed, and on an unknown commit always. The rules and the effect of any action on retention are not measured: no churn prediction or uplift is claimed. [ADR-016](docs/decision-log.md) has the details.

The [walkthrough](docs/growth-workbench-walkthrough.md) has the tradeoffs and a 2-minute demo.

## Storage parity: SQLite now, Postgres + pgvector later

Projects 1 and 2 run on SQLite. `infra/postgres/schema.sql` and `infra/docker-compose.yml` are **parity templates**: they describe the Postgres 16 + pgvector schema the later projects target, mirroring the SQLite ledger tables. They have **not** been executed — Docker and `psql` are not part of the toolchain for either project, and no test touches them. Treat them as reviewed design, not verified infrastructure.

## Docs

- [Eval Lab walkthrough](docs/eval-lab-walkthrough.md)
- [Control Center walkthrough](docs/control-center-walkthrough.md)
- [Document Assistant walkthrough](docs/document-assistant-walkthrough.md)
- [Growth Workbench walkthrough](docs/growth-workbench-walkthrough.md)
- [Discovery and scoping brief](docs/discovery-and-scoping-brief.md)
- [Decision log](docs/decision-log.md)
- [Agent rules](AGENTS.md)
