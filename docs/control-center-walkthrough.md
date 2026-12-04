# Agent Control Center: walkthrough

A reference for explaining and demonstrating Project 2. Figures come from the control code at commit `2045269b`, policy `ironcrest-control-v1`. Agents, operators, records and spend are synthetic.

## 30-second pitch

An agent that can open work orders and export price lists needs limits it cannot talk its way past. The Control Center decides every tool call in code. It permits routine work, asks a person about risky work and refuses the rest. A kill switch and a spending cap apply even after an approval, and a crash cannot turn one approval into two records.

A policy document says what should happen. This project runs 14 probes, one clean run and 13 attacks or failures, and reports whether each control held.

## Architecture

```text
packages/*                    contracts, synthetic_data, policy_guard (gateway, router, idempotency, breaker)
    |
apps/control_center           engine, SQLite control store and back office, probes, CLI
    |
artifacts/c1-control-proof    control_proof.json: 14 probes, 100 checks
    |
apps/control_center_api       loopback FastAPI: 14 endpoints, state in artifacts/c2-control-state
    |
apps/control_center_ui        React + TypeScript: five views, no external assets
```

`ControlCenter` makes every decision. The API translates JSON and adds no authority. It reads the proof file but never writes it.

## Core tradeoffs

### Policy is code, and the default is no

Thirteen rules match on the tool, the caller's role, whether the record belongs to the caller's club, and the priority. A forbid wins over an approval requirement, which wins over a permit. No match is a forbid. The owning club comes from the registry, not from the request. A SHA-256 fingerprint of the rules is stored with each approval, so a changed rule blocks approvals decided under the old ones ([ADR-013](decision-log.md), `packages/policy_guard/gateway.py`).

**Cost:** a new tool or role does nothing until somebody writes a rule, raises the policy version and generates the proof again.

### An approval covers one exact request, once

It is bound to the agent, caller, tool, arguments, target club, idempotency key and policy, and it expires after 15 minutes. Execution checks all of that again, with the kill switch and the budget, in the transaction that consumes the approval. Managers decide for their own club. Rate-card exports and budget caps need corporate compliance ([ADR-013](decision-log.md), `apps/control_center/engine.py`).

**Boundary:** callers are roles, not people, so nothing stops one person from being behind both the request and the approval.

### The back office prevents the second record

The scoped key (club, tool and idempotency key) is `UNIQUE` in the back-office database, and each write carries its attempt number. Reconciling an uncertain write looks for the record. If there is none, the same transaction revokes the attempt, so a stalled writer that wakes up later is refused ([ADR-013](decision-log.md), `apps/control_center/backoffice.py`). The idempotency claims come from the shared spine ([ADR-008](decision-log.md), [ADR-009](decision-log.md)).

**Cost:** an uncertain write waits for a person. Nothing retries it automatically.

**Boundary:** this holds for one SQLite file on one machine. It is not exactly-once delivery to an outside system.

### A proof counts only for the running policy

The API shows a proof only if its policy version and fingerprint match the running gateway and it holds each of the 14 probes once, with exactly the checks that probe makes. Otherwise it answers `503 proof_invalid`. A proof that reports a failed check is still shown, as failed ([ADR-014](decision-log.md), `apps/control_center_api/expected_checks.py`).

**Boundary:** the file is unsigned, and its commit is not compared with the running code. Anyone who can write to `artifacts/` can write a false proof.

### Operator credentials travel with each action

There is no login, session or cookie, so a browser attaches nothing by itself. The server stores salted hashes and prints the credentials once. The UI keeps the active credential in memory and loses it on reload. The API also checks the Host, the Origin, the content type and a 4 KB body limit ([ADR-012](decision-log.md), [ADR-014](decision-log.md), `apps/control_center_api/guards.py`).

**Boundary:** one user, one process, on loopback. Submitting and executing need no credential, because they stand for a trusted agent host. This is separation of duties in a demo, not production authentication.

### The UI does not claim what it could not load

The header shows the policy fingerprint, the breaker and the proof result, or `Unavailable`. A section that fails keeps its error and a Retry button. The session bar gives an update time only when the overview and the proof both loaded; otherwise it says `Refresh incomplete`. An answer that arrives after the operator session changed does not move the focus (`apps/control_center_ui/src/App.tsx`).

## 3-minute demo

Run from the repository root. `demo` is the same story in the terminal: an approved work order, two refusals and a kill switch.

```sh
uv sync
uv run control-center demo
uv run control-center prove-controls
pnpm --dir apps/control_center_ui install --frozen-lockfile
pnpm --dir apps/control_center_ui build
```

Then use two terminals, and open <http://127.0.0.1:4174>.

```sh
uv run control-center-api --state-dir artifacts/c2-walkthrough-state
```

```sh
pnpm --dir apps/control_center_ui preview
```

The API prints three synthetic operator credentials once, when it creates the state directory. Keep that terminal open. For a clean start, use a new `--state-dir`.

| Time | Click | Say |
| --- | --- | --- |
| 0:00 | **Overview**, then **P1 Urgent Work Order** and **Submit request** | The badge says the data is synthetic. An agent asks for an urgent work order. The policy does not refuse it and does not run it: it waits for a person. |
| 0:30 | Choose `operator:gm-downtown`, paste its credential, **Activate Session**. In **Approvals**, give a reason for the newest row and **Approve** | The manager can decide for downtown only. The approval covers these exact arguments, once, for 15 minutes. |
| 1:00 | **Execute Approved**, then **Executions** | One back-office record. Using the approval again is refused with `approval_consumed`. The seeded dead letter and unknown write show the two ways a write can fail, each with its own way out. |
| 1:25 | **Overview**: engage the `downtown` kill switch with a reason, then **Read Incident INC-1002** and **Submit request** | Refused with `kill_switch_club`. The switch stops reads as well as writes. Release it with a reason. |
| 1:55 | Activate `operator:compliance-lead`. Set the `downtown` cap to `0.10` with a reason, then submit the same read | Refused with `budget_exceeded_club`: downtown has already spent more than that. A manager cannot change a cap. |
| 2:30 | **Proofs** | 14 of 14 probes held, with 100 checks, for this policy fingerprint. They include a tampered replay, a kill switch engaged after approval, and a crash after the write. |

Stop both servers with Ctrl+C. The state directory stays in `artifacts/` until you delete it.

## Limitations

- **Synthetic data only.** No model, vendor or real back office is called. Spend is a simulated lifetime total, not a daily allowance.
- **Local only.** One user, one process, on loopback, with no TLS, rate limit, lockout or identity provider. Nothing here is deployed.
- **The machine is trusted.** A program running as the same user can change the database or proof files. The audit triggers stop edits made through SQLite, but such a user can drop them.
- **Known cases only.** The probes show that these 14 cases hold, not that no other case fails.
- **The kill switch stops new calls.** It does not interrupt a write that was already admitted. Breaker state is lost on restart.
- **Developed on Windows.** The POSIX file-mode and `O_NOFOLLOW` tests are skipped there, so those branches have not been run locally.
- **Accessibility is partly checked.** The automated axe checks run in jsdom with contrast disabled. Screen readers, forced-colors mode and non-Chromium browsers have not been tested.
