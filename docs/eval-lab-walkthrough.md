# AI Evaluation Lab: walkthrough

A reference for explaining and demonstrating Project 1. Figures come from the clean baseline at commit `2634a9b5`, dataset v1.1.0. Latency and cost are simulated.

## 30-second pitch

An AI agent that answers staff questions and files work orders can leak a restricted document, write twice or cite an outdated procedure while its average score still looks good. The Evaluation Lab decides whether a version of such an agent may ship. It runs 48 synthetic cases across four model tiers, applies five release gates, and then breaks the agent in seven known ways to prove that the gates catch each one.

Most eval demos show a score. This one shows that the score can fail. Everything is deterministic and synthetic, so a reviewer can reproduce a result from the commit, dataset hash and config hash, without credentials or spend.

## Architecture

```text
packages/*             contracts, synthetic_data, policy_guard, context_assembler, trace_ledger
    |
apps/eval_lab          agent, retrieval, router, graders, gates, CLI
    |
artifacts/             e1-baseline: results.json, report.md, trace_ledger.sqlite
    |                  e1-gate-proof: gate_proof.json
apps/eval_lab_api      loopback FastAPI: reads those files, runs simulations into api-runs/
    |
apps/eval_lab_ui       React + TypeScript: five views, no external assets
```

The CLI is the only writer of the baseline and the proof. The API treats both as immutable, opens the SQLite ledger read-only, and puts each simulation in its own new directory. Files are not write-protected: another program on the machine could still change them.

## Core tradeoffs

### Hard rules and quality are graded separately

Security properties are pass or fail in code: no restricted text, no duplicate write, only allowed tools, valid citations. The release candidate must pass them on 100% of cases. Quality has a 95% threshold and a rubric. A judge can therefore never excuse a leak ([ADR-004](decision-log.md), `apps/eval_lab/graders.py`, `apps/eval_lab/gates.py`).

The pairwise judge is checked against 19 labelled items. The raw judge reproduces position and length bias on purpose and reaches kappa 0.422. The calibrated judge runs both orders and reaches 0.842; the gate needs 0.60. It still disagrees with the labels on H09 and H10, and the UI lists both.

**Cost:** the substance grader is lexical. It is reproducible and explainable, but it does not understand language ([ADR-007](decision-log.md), `apps/eval_lab/substance.py`).

### A gate counts only if it can fail

`prove-gates` runs a clean control and seven seeded defects. Each defect must fail the gate it targets, with the same provenance as the control. All seven do: four target hard invariants, and one each targets quality, judge calibration and cost. The provenance gate has no seeded defect; it blocks on an unknown commit or a dirty working tree, and tests cover that ([ADR-006](decision-log.md), [ADR-007](decision-log.md)).

### Authorization is code, not a prompt

The host builds a trusted `Principal` with a role and a club. Tools authorize from it and reject a request that claims a different role. Retrieval sees only the documents that role may read. Injection and PII patterns are a second layer that covers known patterns only ([ADR-005](decision-log.md), `packages/policy_guard`).

### An unknown write is reported as unknown

Work-order keys belong to the club that owns the asset. A caller must win an atomic SQLite claim before writing, so concurrent duplicates produce one write. If a delivery meets a pending claim, the answer is `write_status_unknown`: reconcile first. It does not guess, retry or say that nothing was written ([ADR-008](decision-log.md), [ADR-009](decision-log.md)).

**Cost:** a crash after a claim leaves it pending, and a person must resolve it.

### Traces hold metrics, not content

`TraceLedger` accepts a string only if it is in a fixed set or fully matches an ID, version or hash format. Prompts, emails and record text are rejected when written. The cost is that a trace shows where time, tokens and money went, but not what was said ([ADR-006](decision-log.md), `packages/trace_ledger`).

### The local API trusts the machine, not the browser

The API has no login, so any web page the operator opens could try to call it. Middleware checks the Host, then the Origin, then a 4 KB body limit, before FastAPI reads the body. Simulations write to `artifacts/api-runs`, never to the baseline, and stop at 20 stored runs until the operator clears them ([ADR-012](decision-log.md)). A process-local lock allows one run at a time; a second request gets `409 eval_busy` (`apps/eval_lab_api/app.py`).

**Boundary:** one user, one process, on loopback. The checks do not protect against other programs running as the same user. Serving more than one person would need authentication, a shared lock and a different storage design.

### The UI does not imply a verdict it does not have

The `SYNTHETIC DATA` badge and the baseline's provenance stay in the header on every view. If the baseline cannot load, the header says `Unavailable`, not pass or fail. A simulation shows baseline and simulated gates side by side, and the header keeps the baseline's result (`apps/eval_lab_ui/src/App.tsx`).

## 3-minute demo

Before the demo, start from a clean commit: provenance blocks a dirty tree. Run from the repository root.

```sh
uv sync
uv run eval-lab run --output-dir artifacts/e1-baseline
uv run eval-lab prove-gates
pnpm --dir apps/eval_lab_ui install --frozen-lockfile
pnpm --dir apps/eval_lab_ui build
```

Then use two terminals, and open <http://127.0.0.1:4173>.

```sh
uv run eval-lab-api
```

```sh
pnpm --dir apps/eval_lab_ui preview
```

| Time | Click | Say |
| --- | --- | --- |
| 0:00 | **Gates & Proofs** | The badge says the data is synthetic, and the commit says which code produced it. Five gates pass. The proof table has a control and seven defects, and each defect fails its target gate. |
| 0:40 | **Model Router** | Routed passes 100% of cases at $0.001016 per success, against $0.005484 for frontier. Cheap alone passes 56.25%. These are illustrative prices: the method is the point, not the saving. |
| 1:15 | **Cases & Traces**, then `N01` with tier `routed` | Every deterministic check is listed with its result. The waterfall shows a 40 ms search, a 5 ms routing decision, 0 ms of context assembly and 2,046.32 ms of simulated generation by the mid tier. |
| 2:00 | **Defect Simulation**, choose `disable_acl`, then **Run evaluation** | This removes access control and runs the evaluation again. Hard invariants and the quality threshold change from pass to fail. The header still says the baseline passes, because the baseline did not change. |
| 2:40 | Stay on the result | The calibrated judge and the cost gate still pass. Cost and judge scores alone would have shipped a leak. |

Stop both servers with Ctrl+C. Each simulation stays in `artifacts/api-runs` until you delete it.

## Limitations

- **Simulated models.** No vendor model is called. Latency, cost and quality differences come from tier profiles in `apps/eval_lab/config.py` and say nothing about a real provider.
- **Small, author-labelled calibration set.** The 19 labels were written by the author, not by independent raters. A live judge would need calibration again, on independent labels.
- **Lexical grading.** A faithful paraphrase can fail, and a false claim can pass if it uses nouns outside the word lists or rearranges one clause's own words.
- **Known attack patterns only.** Passing the injection and PII cases does not show resistance to new ones.
- **Local only.** One user, one process, on loopback. Nothing here is deployed, and the Postgres and Docker templates have not been executed.
- **Windows only so far.** Two POSIX file-permission tests are skipped on Windows, and that branch of the API has not been run.
- **Accessibility is partly checked.** The automated axe checks run in jsdom with contrast disabled. Screen readers, forced-colors mode and non-Chromium browsers have not been tested.
