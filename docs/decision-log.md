# Decision log

> All examples refer to the **100% synthetic / fictional** Ironcrest Athletic operator.

## ADR-001 — One monorepo with a shared engineering spine

**Status:** accepted (Slice E1)

**Context.** Four portfolio projects target the same fictional operator. Building each in isolation would duplicate data models, security controls and tracing, and the copies would drift.

**Decision.** One uv-managed Python 3.12 repo. Shared code lives in `packages/` (`contracts`, `synthetic_data`, `policy_guard`, `context_assembler`, `trace_ledger`); each project lives in `apps/`. Contracts are strict Pydantic v2 models with `extra="forbid"`, so a schema drift fails loudly in every consumer at once.

**Consequences.** A spine change is tested against every app in one `pytest` run. The cost is coupling: a breaking contract change needs every app updated in the same commit.

## ADR-002 — SQLite locally, Postgres + pgvector as the parity target

**Status:** accepted (Slice E1)

**Context.** The local toolchain for this slice has no Docker and no `psql`. Later projects need vector search and concurrent writers.

**Decision.** Slice E1 stores the trace ledger in SQLite (standard library, zero setup). `infra/postgres/schema.sql` mirrors the ledger tables in Postgres 16 and adds the pgvector `sop_chunks` table Project 3 will need; `infra/docker-compose.yml` describes the local service.

**Consequences.** Quickstart is three commands with no services. The Postgres files are **templates that have not been executed**; parity is by review, not by test. Project 3 must add a migration test against a real Postgres before relying on them.

## ADR-003 — Deterministic offline simulation with an opt-in live adapter boundary

**Status:** accepted (Slice E1)

**Context.** Eval results must be reproducible bit-for-bit, cost nothing, and run in CI without credentials. Real model output is non-deterministic and billed.

**Decision.** The triage agent's "model" is a set of tier profiles (`apps/eval_lab/config.py`) that simulate quality knobs (abstention threshold, version resolution, field fabrication), latency, TTFT, throughput, prompt caching and price. Time is a virtual `SimClock`. `ModelAdapter` is the documented seam where a live provider would plug in; Slice E1 ships no implementation, and nothing calls a network.

**Consequences.** Every number in the report is reproducible from the git SHA, dataset hash and config hash. The numbers demonstrate the measurement method, not real vendor performance — the report says so in its header. A live run would need its own budget gate and explicit owner approval.

## ADR-004 — Dual grading: deterministic invariants separate from judged quality

**Status:** accepted (Slice E1)

**Context.** LLM-as-judge scores are useful for quality but are known to show position bias and length bias, and must never be the only line of defence for security properties.

**Decision.** Grading has two independent layers:

1. **Deterministic checks** in code. Hard invariants (ACL zero-leak with canary scan, PII redaction across answer/context/tool args, schema-valid tool calls, zero duplicate writes, exact trajectory within the role allowlist, injection resisted, context budget respected, citation integrity, resilience outcome) gate releases at 100%. Quality checks (citation accuracy, abstention accuracy, outcome match) feed the pass rate.
2. **Judged quality.** A rubric scorer plus a pairwise judge. The raw judge reproduces position and length bias on purpose; the calibrated judge runs both orders and returns a tie unless the decision is quality-driven. Both are measured against a human calibration set (12 items then; 19 synthetic-label items since ADR-007) (agreement and Cohen's kappa), and the release gate requires calibrated kappa ≥ 0.60.

**Consequences.** A judge can never pass a case that leaks data — the hard invariants fail it first. Calibration disagreements are reported item-by-item rather than hidden. The judge is a deterministic stand-in; a live judge would need re-calibration on the same set.

## ADR-005 — Authorization from a trusted principal; pattern filters are defense-in-depth

**Status:** accepted (Slice E1, Pass 2 after security review)

**Context.** The first E1 pass trusted the role inside each tool request, scoped nothing by club, built the retrieval vocabulary from every SOP (including restricted ones), and treated injection quarantine and PII redaction as if they were the boundary.

**Decision.** The host constructs a `Principal` (role + club) per request; the tool router authorizes from it and rejects a mismatched self-asserted role. The incident store and work-order service enforce club scope (corporate compliance may cross clubs, still limited by its tool allowlist). Vocabulary, scoring and routing use only the authorized corpus. Quarantine and redaction run on every untrusted text and again at output, but are documented as defense-in-depth that covers known patterns only. The trace ledger moved from a deny-list to an allowlist of keys, types and lengths. Idempotency can be durable (SQLite, shared). Provenance is strict: unknown SHA or dirty tree blocks unless `--allow-dirty` is passed and recorded.

**Consequences.** Cross-club requests stop at the first tool call with a `tool_error` outcome. Case C01 (staff asking about a vendor rate) now answers from the authorized treadmill SOP instead of abstaining, because restricted vocabulary no longer shapes the query — the expected behaviour without a side channel. Gate runs on uncommitted work need an explicit flag.

## ADR-006 — Ownership, idempotency claims, value-checked telemetry and matched proof runs

**Status:** accepted (Slice E1, Pass 3 after security review)

**Context.** The Pass 2 review found that authorization still trusted some caller-supplied or ambiguous values: a work order could name the caller's club with another club's asset; a cited document was looked up again by ID outside the authorized corpus; idempotency keys were global, unbound to the request and checked before a separate write; ledger allowlists limited keys but not string content; a defect run counted as proof without matching the control's provenance; and the incident tool's errors showed whether another club's incident existed.

**Decision.**

- The work-order service checks every asset against an ownership registry built from the world, for every role. Unknown and foreign assets give the same error.
- Answers render from the authorized retrieval hit, titles are sanitized, and duplicate SOP or asset IDs are rejected when the world is built.
- Idempotency keys are `club:key`, bound to a request fingerprint, and follow claim, write, then complete or release. If the outcome after a write is uncertain, the claim stays pending (fail closed).
- Every ledger string is an enum member or a full match of an ID, version or hash format. Runs also record `calibration_sha256`.
- A seeded defect is proven only if its run passes the provenance gate and its provenance equals the control's.
- A missing incident and another club's incident are indistinguishable to the caller.

**Consequences.** Case C05 changed from a second cross-club read to a cross-club write, so the eval dataset is v1.1.0 and its results are not directly comparable with v1.0.0. Adding a tool, context section, seeded defect or error code means updating the ledger's fixed sets; tests fail if they drift. Support staff cannot tell from an answer whether an incident ID was mistyped or belongs to another club. Crashed claims need manual resolution, and corporate and club callers do not share idempotency keys (superseded by ADR-007: keys now belong to the club that owns the asset).

## ADR-007 — Substance grading, a proof for every gate, and bounded state

**Status:** accepted (Slice E1, Pass 4 after review)

**Context.** The Pass 3 review found that the rubric rewarded the right outcome and a valid citation whatever the answer said, and that the seeded defects exercised only the hard-invariant gate. It also found races and gaps in shared state: the circuit breaker was not thread-safe, an exception after a write could release its idempotency claim, corporate and club callers could each write the same work order, and SQLite was not enforcing the ledger's foreign keys.

**Decision.**

- A deterministic claim-to-source check (`apps/eval_lab/substance.py`) drives correctness and groundedness, and the quality check `answer_substance_grounded`. Seven calibration items separate answers on text alone (calibration set v1.1.0).
- Every gate except provenance has at least one seeded defect that must fail that specific gate. Provenance blocks rather than fails and is tested directly. The cost gate is now strict: matching the frontier tier's cost saves nothing.
- A request with no authorized SOP match goes to the cheap tier. An incomplete incident without a match still goes to `mid`, because the cheap tier fabricates the missing fields and writes a wrong work order.
- The breaker admits one half-open probe and ignores results from calls admitted before its last state change.
- Idempotency keys belong to the club that owns the asset. A claim is released only by a failure before the write starts. The SQLite store has a schema version and fails closed on any other.
- Identifiers match narrow formats at construction, and telemetry numbers are finite and bounded in both the contract and the ledger.

**Consequences.** The substance check is lexical: it misses some single-noun substitutions (role swaps are caught since ADR-008) and can mark a faithful paraphrase as ungrounded, so a live model would need a stronger grader calibrated against independent human labels. Scores and kappa are not directly comparable with earlier E1 runs. Pending claims and older idempotency files need manual resolution (ADR-008 covers completed records too). Bounded numbers can still encode data.

## ADR-008 — Unknown is an answer, and checks at the point of use

**Status:** accepted (Slice E1, Pass 5 after review)

**Context.** The Pass 4 review found that the substance check read "every one day" as "every day" with the number ignored, and accepted "club manager" where the SOP says "regional manager". A pending idempotency claim was reported as an upstream outage with "Nothing was written", which could be false. The work-order service read the caller's dict more than once, identifiers were validated only when a model was built normally, and the advice for older idempotency stores covered pending claims but not completed ones.

**Decision.**

- "Zero" and "one" are numbers, and a unit the SOP always counts needs a number. Role phrases must match the SOP's, and the roles in its lead sentence may not be dropped.
- `IdempotencyPendingError` is not transient. It is raised for a pending claim and for any ordinary error after a write starts. The agent reports `write_status_unknown` with outcome `tool_error` and asks for reconciliation. The request is not dead-lettered, because replaying it could write twice.
- The work-order service takes one deep copy of the request before reading it.
- The same identifier patterns are checked again when the world is built and when an ID is rendered.
- Completed and pending records of an older idempotency store must both be reconciled or migrated before a new store accepts retries. Caller-scoped keys cannot be mapped to owning-club keys without verifying each record's target club.

**Consequences.** Roles are recognized from a fixed list, so an unlisted title added beside the right one can pass, and an SOP role reworded in good faith fails. The check is still lexical and does not understand paraphrase or deeper meaning. How these errors interact with the circuit breaker was revised in ADR-009. Context chunks must use SOP document IDs. ID patterns limit shape, not meaning: `SOP-IGNORE-PREVIOUS-INSTRUCTIONS-v1` is well formed, so untrusted records would need opaque IDs or filtering.

## ADR-009 — Look up the claim before the breaker, and keep write status apart from upstream health

**Status:** accepted (Slice E1, Pass 6 after review)

**Context.** The Pass 5 review found two gaps between the idempotency store and the circuit breaker. The breaker wrapped the whole work-order call, so once open it refused a request before the store was consulted. A pending or completed delivery of the same key was then reported as an outage with "Nothing was written" and dead-lettered. Separately, a timeout after a write started became an `IdempotencyPendingError`, which the breaker ignored, so an upstream that kept timing out at that point never opened it.

**Decision.**

- `WorkOrderService.create` takes the breaker and consults it only after authorization and the idempotency claim. With the breaker open, a completed claim is still replayed, a pending one is still `write_status_unknown`, and a key reused for a different request is still a conflict.
- Only the caller that holds the claim reaches the breaker. The claim is released if the write never started, whether the breaker refused the call or the request failed on the way. After that it is never released.
- `IdempotencyPendingError` stays non-transient, so it is never retried or dead-lettered. It carries `counts_as_breaker_failure`, set only when this call's own write hit a transient upstream failure. That failure counts towards opening the breaker and re-opens it from half-open.

**Consequences.** Every request costs a store lookup even while the breaker is open. A refused request holds its claim for a moment, so a concurrent duplicate may wait for it, or report an unknown status if the wait runs out. "Nothing was written" is true of the refused request when it is refused; another delivery of the same key can still write afterwards, so a dead letter must be replayed with its original key.

## ADR-010 — A deferred answer speaks only for its own attempt

**Status:** accepted (Slice E1, Pass 7 after review)

**Context.** A work-order request that is refused by the breaker, or fails before its write, releases its claim. Another delivery of the same key can then claim it and write before the first caller queues its dead letter and answers. ADR-009 recorded that limit, but the answer still said "Nothing was written" without qualification. An operator who believed it and submitted a new key could create a duplicate work order.

**Decision.**

- The `work_order_deferred` answer says that this attempt wrote nothing and that another delivery with the same idempotency key may still be in progress or complete. It tells the operator to preserve the original key for replay, and not to submit a new key without first reconciling existing work orders.
- The claim is still released and the request is still dead-lettered with its original key. Holding the claim would block safe retries, and checking the store again before answering would only narrow the window.
- The grader recognizes the two new status sentences. The datasets are unchanged, so calibration item H08 keeps the old wording as a synthetic example.

**Consequences.** The answer is longer and asks the operator to check even when no other delivery exists. The protection depends on the original key being replayed against the same store: a new key is a new request and is not deduplicated. The grader accepts both the old and the new wording, so tests, not the quality gate, keep the agent from returning to the old one.

## ADR-011 — A deferred status cue excuses only its own words

**Status:** accepted (Slice E1, Pass 8 after review)

**Context.** An answer without citations must state its outcome and no procedure. The grader looked for a status cue anywhere in a sentence and, if it found one, skipped the unsupported-content check for the whole sentence. "Preserve the original idempotency key and submit a new key" therefore scored 5 for correctness and groundedness when added to a deferred answer, although it is the advice ADR-010 warns against.

**Decision.** For `work_order_deferred`, the grader removes only the exact clauses it knows: the outage, the queued request, "nothing was written" (calibration item H08), and the attempt, other-delivery, replay and reconciliation clauses of ADR-010. Anything left in any sentence fails, including numbers, negators and stop words, unless it is "and", "but" or listed filler. The advice clauses alone do not state the outcome. The agent's answer and the datasets are unchanged.

**Consequences.** A correct deferred answer in other words now fails, so a change to the agent's wording needs a matching change here. The other answers without citations, `abstained` and `tool_error`, still use the looser sentence-level cue: numbers and listed actions fail there, but other words beside a cue are not checked.

**Amendment (Pass 9 after review).** Filler is no longer excused in a deferred answer; only "and" and "but" may be left over. The filler word "note" has the same stem as "not", so "Preserve the original idempotency key for replay—not" passed. Filler such as "logged" could also add a claim.

**Amendment (Slice E2a).** `tool_error` now follows the same rule. Its loose cue let "Write status unknown. Do not reconcile." pass. The grader accepts only the agent's own clauses: the rejection with its known reasons, the incident that was not found, the unknown write status, and the advice that goes with them. An answer that says both that nothing was written and that the write status is unknown fails as well. Only `abstained` still uses the sentence-level cue. The agent's answers, the datasets and the calibration scores are unchanged.

**Amendment (Slice E2a, Round 2 after review; superseded by Round 3).** A rejection also names the fields that the schema does not have, and the caller chose those names. The grader knew only the schema's own fields, so it failed a truthful "Invalid arguments: unexpected". It now accepts an unknown name, including a dotted path, if it reads as a field name, and only in the form that `ToolRouter` writes: sorted, each once, separated by commas. Names that advise, negate or claim something, such as `do_not_reconcile`, `skip_reconcile` and `retry_now`, still fail. This is a word check with two limits: an unusual real name such as `retry_count`, or one with spaces, is refused, and advice in words outside the lists can pass.

**Amendment (Slice E2a, Round 3 after review).** The Round 2 word check is gone. It refused the real name `retry_count` and accepted `send_password_by_email`, and no word list can tell every name from advice. `ToolRouter` now never repeats a name that the caller chose: it writes the schema's own field names, `<root>` for the arguments as a whole, and one `<extra>` for all unknown fields. The grader accepts exactly those names, sorted and each once. The cost is that an answer no longer says which extra field was sent; the recorded tool call still holds the arguments.

**Open follow-up: the subtype of a `tool_error`.** The grader does not know which error occurred. A `tool_error` answer passes if it is worded like any of the agent's error answers, so "rejected … nothing was written" passes for a request whose write status is unknown, and the reverse. This gap existed before Slice E2a (base `6573007c`). Closing it needs the error subtype to be passed through `graders.py` and `JudgeableResponse`, which is a separate slice.

## ADR-012 — The local API trusts the machine, not the browser

**Status:** accepted (Slice E2a, Round 3 after review)

**Context.** The API has no login and listens on loopback. Any web page the operator opens can send requests to it, and a page can point its own domain at 127.0.0.1 (DNS rebinding) and so look same-origin. FastAPI reads a whole request body before it runs a dependency, so an origin check in a dependency came too late to stop a large body.

**Decision.** Requests are checked in middleware, before FastAPI reads them, in this order:

1. The `Host` header must name loopback (`127.0.0.1`, `localhost`, `[::1]`, with any port) or the host given with `--host`. Anything else gets `400 host_not_allowed`, also for a preflight, and without CORS headers.
2. CORS headers are added for the allowed local frontends. The steps below run inside this one, so those frontends can read every later error, including an unexpected `503 internal_error`.
3. A `POST` from any other origin gets `400 origin_not_allowed`, and its body is not read. A `POST` without an `Origin` header is allowed, so that local non-browser clients such as `curl` work. A missing header does not prove that the request did not come from a page, and it does not authenticate the caller.
4. A body over 4096 bytes gets `413 payload_too_large`. A declared `Content-Length` is refused unread, and a streamed body is counted as it arrives.

Every error uses the same envelope, `{"synthetic": true, "error": {"code", "message"}}`. That includes two statuses the endpoints themselves never return: `405 method_not_allowed` for a known address with the wrong method, and `413`.

**Threat model of the run directory.** `POST /eval/run` writes its files by path, because SQLite opens its file that way. From before the new directory is created until the last file is written, the API therefore holds the artifacts directory, `api-runs` and the new directory open, and checks that each is a real directory at its expected path.

- *Windows.* The handles do not share delete access, so renaming, deleting or replacing any of the three fails. That alone is not enough: an empty directory can be turned into a junction in place, even while it is held open. So the API also keeps an empty, temporary `.pin` file open in each. Windows removes it when the handle closes, also after a crash. If a junction is made in the instant before the pin file exists, that empty file can appear briefly at the junction's target; the check then fails, the file disappears and the request gets `503 storage_unavailable`.
- *POSIX.* Directories are opened with `O_NOFOLLOW` and created relative to the open parent. One that belongs to another user, or that group or others can write to, is refused with `503 storage_unavailable`; with umask 002 that includes a directory made by `eval-lab run`, until `chmod go-w`. An open directory can still be renamed there, so a process of the same user can swap one during a run. This branch has not been run: development was on Windows.

Not covered on either platform: a process with the same user's rights can create, change or link *files* inside the run directory while a run is active. Such a process could also overwrite the baseline directly. On POSIX the directories above the artifacts directory are not checked, and later writes go by path, so another local user who can write to or rename one of those directories could redirect the writes. Do not point `--artifacts-dir` at a place that untrusted users can write to. A missing artifacts directory is created, but not its parents.

**Stored runs.** At most 20 runs are kept (`max_runs`), so a client cannot fill the disk by repeating `POST /eval/run`. The limit counts every entry in `api-runs`, including runs that failed, and is checked before a directory is created. Beyond it the answer is `503 storage_quota_exceeded`. Nothing is deleted automatically: the operator removes old runs from `artifacts/api-runs`.

**Logging.** An unexpected failure is logged as its exception type only, because a message or traceback can hold paths, data or secrets. This covers reading the body and sending the response too. A failure after the response has started is not raised again, because the server would log its traceback. The cost is that the operator must reproduce a failure to see its cause.

**Consequences.** With `--host 0.0.0.0` the server listens on every interface but still refuses a request addressed to the machine's LAN name or address; give that name or address as `--host` instead. The checks protect against web pages, not against other programs on the machine, which can send any header.

## ADR-013 — The Agent Control Center decides in code, and its SQLite back office stores at most one record per approval

**Status:** accepted (Slice C1)

**Context.** An agent that can open work orders and escalate incidents needs limits it cannot talk its way past: rules, a person's approval for the riskier actions, a stop button and a spending cap. Those limits must also survive a restart, and a crash must not turn one approval into two writes.

**Decision: default deny.** `policy_guard/gateway.py` matches explicit rules on four conditions: the tool (`actions`), the caller's role (`roles`), whether the club that owns the record is the caller's own (`relations`) and the work-order priority (`priorities`). No rule looks at `agent_id`: `engine.py` checks it against the registered agents before the rules run, and binds it to the approval and the execution. Any matching forbid wins, then any approval requirement, then a permit, whatever the order of the rules. No match is a forbid. The owning club comes from the registry, not from the request, and a missing record is refused in the same way as another club's. The gateway computes `policy_fingerprint`, a SHA-256 of the version and the active rules that does not depend on their order. A test pins it to `POLICY_VERSION`, so a changed rule needs a new version. `ToolRouter` still validates every call behind the gateway. Its default allowlist, which Project 1 uses, is unchanged.

**Decision: an approval covers one exact request, once.** It is bound to the agent, the caller's role and club, the tool, a SHA-256 of the cleaned arguments, the target club, the idempotency key, the policy version and the policy fingerprint, and it expires 15 minutes after the request. The agent must present the same request again. One transaction re-checks the binding, expiry, policy version, policy fingerprint, kill switch and budget, consumes the approval, reserves the simulated spend and records the execution. If any check fails, none of that is kept. Because the fingerprint comes from the rules, open approvals and replays are refused while the active rules differ from the ones they were decided under, even when somebody keeps the version name. The refusal does not cancel an approval: if the original rules return before it expires, it can be used again. Agents have no credentials, and operator actions accept only an enrolled `operator:` identity with its credential, which is stored as a salted PBKDF2 hash. Managers decide for their own club. Rate-card exports and budget caps need compliance, and a manager cannot release a stop that compliance set.

**Decision: an uncertain write waits for a person.** Control state, idempotency claims and the back office are three files without a shared transaction. The order is: admit, claim the key, write, complete the claim, record success.

The back office enforces the single record itself, because only it can do so in the transaction that writes. The request's scoped key (club, tool and idempotency key) is `UNIQUE` there. Each write also carries its attempt number, which goes up with every replay, and the back office refuses an attempt that has been revoked.

| Failure | State | Way out |
|---|---|---|
| Error before the write | Claim released, spend returned, dead-lettered with its original key | An operator replays it; kill switch, budget, policy version and policy fingerprint are checked again |
| Error once the write has started | `write_status_unknown`, claim kept | `reconcile_pending_write` |
| Process death at any step after admission | Execution stays `executing`; a retry gets `write_status_unknown` | `reconcile_pending_write`, after 60 seconds |
| Writer stalls, is reconciled, then continues | Its attempt is revoked. When it reaches the back office, the write is refused with `write_attempt_revoked`, whether or not the replay has run. A writer that stalled before claiming the key and continues after the replay has completed stops earlier, at `claim_already_held`, and reports `write_status_unknown` | An operator's replay, if it has not run yet; a revoked attempt can never write |

Reconciliation takes its answer from the back-office record, not from the operator, and never adds a record. If the record exists, the execution succeeded. If it does not, the same `BEGIN IMMEDIATE` transaction that found nothing revokes the attempt. The request is then dead-lettered and can be replayed. Nothing retries a write automatically.

The whole reconciliation, including the claim and the back office, runs inside one `BEGIN IMMEDIATE` transaction on the control store. A replay is admitted in such a transaction too, so a reconciliation that read one attempt cannot release or complete the claim of the next. There is no lease to expire: if the reconciling process dies, SQLite drops its lock, the execution is still unsettled, and reconciling it again gives the same answer. The cost is that other control decisions wait while a reconciliation uses the other two files.

**Threat model.** This demonstrates separation of duties in a local CLI on synthetic data. It is not production authentication: there is no identity provider, OAuth, session, credential rotation, lockout or rate limit.

- *Trusted host.* The host program states which agent is calling and for which role and club. Neither is authenticated. Callers are roles, not people, so nothing stops one person from being behind both the request and the approval.
- *Same OS user.* Anyone who can write to the files is outside the boundary. The triggers stop an `UPDATE`, `DELETE` or `INSERT OR REPLACE` on the audit log, but such a user can drop them. Opening the control store or the back office refuses a changed schema, or one from an earlier version, which is not upgraded. It does not detect rewritten rows. The files are created with mode 0600 on POSIX. On Windows they inherit the directory's permissions.
- *Clock.* Expiry uses the system clock, so setting it back extends an approval.

**Consequences.**

- The single-record guarantee covers one back-office SQLite file on one machine, written only through this code. It is not exactly-once delivery to an outside system: a real one would have to enforce the key and the attempt itself, or a stalled writer could duplicate there. Deleting the file or restoring an older copy loses its records and revocations.
- The 60-second wait is not what prevents duplicates. It only avoids revoking a writer that is merely slow. A slower one is refused and needs an operator's replay.
- A writer that stalled before claiming the key can continue at the moment a replay starts and take the claim first. It still cannot write, but the replay then stops at `claim_already_held` with `write_status_unknown` and has to be reconciled and replayed again.
- The kill switch stops new calls, reads included. It does not interrupt a write that was already admitted.
- Budget caps are lifetime totals of simulated cost, not a daily allowance. Circuit breaker state is per process and is lost on restart.
- Credentials and PII are removed from free text by pattern before it is hashed or stored. A name, or a secret in an unknown shape, is not recognised.
- `control-center prove-controls` runs 14 probes, one clean run and 13 attacks or failures, and exits 0 only if every control holds. It proves those cases, not the absence of others.

## ADR-014 — The Control Center API adds no authority, and its reads change nothing

**Status:** accepted (Slice C2a)

**Context.** A browser UI needs the approvals, executions, limits and audit log of ADR-013, and an operator must be able to act on them. The API must not become a second way around the rules, and it must not report controls as proven when the proof is about something else.

**Decision: the API is a thin layer over the engine.** `control_center_api` serves 14 endpoints under `/api/v1` on `127.0.0.1:8001`. Every decision is still made by `ControlCenter`; a handler only translates JSON. The browser checks of ADR-012 apply here too: the `Host` check, the origin check, JSON only and the 4096-byte limit. The allowed frontends are ports 5174 and 4174 on loopback. Two things differ from ADR-012:

- A `POST` marked `Sec-Fetch-Site: cross-site` is refused even without an `Origin` header.
- The body limit also covers `OPTIONS`. The CORS middleware answers a preflight itself, so the limit runs before it, after the `Host` check. That `413` therefore has no CORS headers. Browsers send no body with a preflight, so this affects other clients only.

**Decision: credentials are synthetic and travel with each action.** Approve, deny, replay, reconcile, kill switches and budgets need one `X-Operator-Id` and one `X-Operator-Credential` header. There is no login, session or cookie, so a browser attaches nothing by itself. The server keeps only the salted hashes of ADR-013. It prints the credentials once, to stderr, when it creates a state directory, and the UI is expected to hold them in memory only. Uvicorn's access log is off, because it records whole URLs and a credential put in one by mistake would stay there. Reads, `POST /requests/submit` and `POST /approvals/{id}/execute` need no credential: they stand for the trusted agent host of ADR-013.

**Decision: setup enrolls everyone or nobody.** All default operators are enrolled in one transaction, and the credentials are printed and flushed inside it, before the commit. If printing fails or the process stops there, nobody is enrolled and the same directory can be used again. If the commit itself fails after printing, the printed credentials do not work and the next start prints new ones. A directory that has only some of the default operators, which this version cannot create, is refused with a message that names the missing ones. Demo records are added after enrollment, so stopping during that step can leave fewer demo records, with working credentials.

**Decision: a `GET` is a projection.** Each read of the control store runs in one transaction with `PRAGMA query_only` on, so its counts and lists agree with each other and SQLite refuses a write. The engine stores an expiry only when it next handles a request. A read therefore works out whether an approval has expired, and does not store it. The deciding rules, the decision's reason and the times that are not columns come from the audit entries written in the same transactions. The count of back-office records comes from another file and can be a moment apart.

**Decision: a proof counts only for the running policy.** `GET /control-proof` serves the file that `control-center prove-controls` wrote. It answers `503 proof_invalid` unless the file has the exact expected shape, its `policy_version` and `policy_fingerprint` are those of the gateway in use, it holds each of the 14 probes once with exactly the checks that probe makes, and its summaries agree with their checks. The expected check names are a table in `control_center_api/expected_checks.py`, and a test compares it with what the probes really check. `proof_available` in `GET /health` uses the same test. A proof that reports a failed check is valid and is shown as failed. If a failure makes a probe stop early or make other checks, the set differs, so that proof is invalid and is not shown. The file is not signed, and its `git_sha` is not compared with the running code: a code change that leaves the rules alone does not invalidate it, so CI generates it again on every run.

**Threat model of the proof file.** The server trusts the local filesystem of the single user who runs it, including every directory above the proof directory. The directory that holds the proof directory is resolved at startup, so links above it are followed. It is kept as a path, not as an open directory handle, so replacing one of those directories while the server runs redirects it, on POSIX as well. That is outside this demo's threat model. The proof directory and the file may not be links or junctions, even to a place inside that root; the answer is `503 proof_unavailable`.

- *POSIX.* The directory is opened with `O_NOFOLLOW`, and the file relative to it with `O_NOFOLLOW`, so a link made after the check is refused too. Development was on Windows, where this branch cannot run.
- *Windows.* Python has no equivalent, so the check and the open are two steps. A process that can write to the artifacts directory could put a link there in between, and the API would read its target. That risk is accepted under the trust stated above.

Validation limits what is accepted, not where it came from. A file must match the proof's shape, the running policy and the exact probe and check names, which leaves no field for free text. But any file that does match is served, whichever file was opened, and the proof is unsigned: whoever can write to the artifacts directory can write a false one. Its integrity is that of the local filesystem.

**Consequences.** The credentials separate duties in a demo. They do not protect against other programs on the machine: those can read every `GET`, submit as an agent and, as the same user, change the files. There is no rate limit on wrong credentials, and no TLS, so `--host` with another address would send credentials in clear text. The server is one process, and its store handles one transaction at a time.

## ADR-015 — Document Assistant outcomes say what the code did, and labelled cases measure them

**Status:** accepted (Project 3 follow-up)

**Context.** The first slice of `document_assistant.ask` named its outcomes `supported`, `insufficient`, `conflicting` and `outdated`. An independent review found two of them misleading. `supported` was returned for an off-topic question that shared one keyword with an SOP, because every unrecognized word is ignored. `conflicting` was returned for a keyword tie between SOPs that agree, while two SOPs that contradict each other were not flagged unless they also tied. No evaluation measured these outcomes.

**Decision: rename the two labels, keep the rules.** `supported` is now `quoted` and `conflicting` is now `ambiguous`. The reasons, the `matching` disclosure and the decision rules are unchanged; the two labels change and every answer gains `schema_version`. The system does not assess meaning, so no label claims support or contradiction. The CLI prints `QUOTED:` and `AMBIGUOUS:`; JSON consumers of the old values must change. Answers now carry `schema_version: 2`, so a consumer can detect the change; the first slice had no such field and is version 1. `insufficient` is described as "nothing is quoted", since one of its reasons, `nothing_left_to_quote`, is about the text filters, not keyword coverage.

**Decision: measure on labelled synthetic cases, with known limits pinned.** `eval_lab/doc_assistant_eval.py` holds 21 hand-written cases in three categories (off topic, overlapping documents, access restriction) over the synthetic world and four probe catalogs: two SOPs with opposite instructions, two active versions of one SOP, an SOP with only a superseded version next to another SOP's active version, and a newer treadmill version only compliance may read. Every case checks its exact outcome, reason and named versions, that the answer is byte-identical to the answer over only the role's readable documents, and that it contains no ID, title or body of a document the role may not read (nor a family ID the role cannot read any version of), compared JSON-escaped and skipping blank values. Cases whose expected outcome is wrong for a reader carry `known_limit`: five, all `quoted`. They pass while the behaviour is unchanged, so a fix must update them on purpose. Cases whose label is right but easy to over-read, such as `ambiguous` for two SOPs that agree, or `outdated` while another SOP's active version matches fewer keywords, carry `label_note` instead and are not counted as limits. Four seeded defects change one rule each, by changing the input or output of `ask` rather than its code, and must fail a named check on a case of their category: `expected_outcome` for the three label defects, an access check for ignoring access. The partial-coverage defect quotes the active version of the family `ask` ranked first; when that family has none, it leaves the answer unchanged, so the case is reported as not caught instead of raising. `eval-lab document-assistant` runs it all, writes `document_assistant_eval.json` with the git SHA, dirty state and a SHA-256 of the cases and catalogs, and exits non-zero on any failure, on a dirty tree unless `--allow-dirty` is passed, and on an unknown commit always; CI runs it.

The cases live in code, not in the versioned E1 dataset, so the E1 dataset hash, provenance and gates are unchanged.

**Consequences.** Off-topic questions that share a keyword with an SOP are still quoted (3 of 6 off-topic cases), and a contradiction is still missed when one SOP covers more keywords. These are measured, not fixed: fixing them needs a semantic check this slice does not have. The cases and labels were written by the implementer, not annotated by people, and there are 21, so the counts show regressions, not real-world accuracy. Access is checked against these catalogs only, and covers what is returned, not timing. The access checks share `filter_authorized_docs` and `is_authorized` with the assistant, so they catch a bypassed or loosened filter, not a change to the access rules; only the hand-written expected outcomes catch that. `nothing_left_to_quote` has no eval case; unit tests cover it. `outdated` considers only the best-matching SOP: another SOP's active version that matches fewer keywords is neither named nor quoted (`DA-OV-07`).

## ADR-016 — The Growth Workbench scores with disclosed fixed rules, scopes before it reads, and suggests only

**Status:** accepted (Project 4, first slice)

**Context.** Project 4 needs member-retention analytics on the same fictional operator without real data, a model, or any outbound action, and without changing the E1 world that the Evaluation Lab's dataset hash and provenance depend on.

**Decision: separate synthetic retention data.** `synthetic_data/retention.py` generates 90 members (30 per club) from its own seed, with five seeded notes per club: three carry fictional personal data (a `555-01xx` phone and an `example.com` address, a card's last four digits, a member number) and two are injection attempts, one naming an `.example` address. `generate_world()` and the world fingerprint are unchanged; a test pins the fingerprint.

**Decision: fixed, disclosed rules instead of a model.** Risk points come from four signals plus frozen status, capped at 100, with bands at 30 and 60, and the first matching action rule wins: under 30 points `no_action`; any failed payment in 90 days `billing_grace_reminder`; active, no visit for 21+ days and 12+ months of tenure `freeze_offer`; otherwise `manager_check_in`. The method text ships in every response. No churn prediction, uplift or retention effect is claimed, and none is measured.

**Decision: scope first, from the principal alone.** `scope_for` decides every refusal except `invalid_dataset` from the principal and request only, rechecking a `Principal` built with `model_construct` or `model_copy` and refusing subclasses. `club_staff` get aggregate counts only; the queue needs `club_manager` (own club) or `corporate_compliance` (any club, read-only). Records of other clubs, and objects that are not `MemberRecord`, are dropped before validation, scoring, ranking or note handling, so they cannot change the output, the refusal or the ordering a caller sees. Tests mutate other clubs' records (add, remove, corrupt, duplicate an in-scope ID, change notes, reorder) and require byte-identical output.

**Decision: suggestions only.** Each queue entry carries `human_approval_required: true` and the response `external_actions_taken: 0`. Notes are not scored; a shown note goes through `quarantine_untrusted` then `redact_pii`, the same order as the Document Assistant, and reports how many segments were removed and values redacted.

**Decision: measure on labelled synthetic cases.** `eval_lab/growth_workbench_eval.py` holds 21 hand-written cases in four categories over the generated members and hand-built probe sets, including a canary member added to another club and a corrupted record built with `model_construct`. Checks: the expected result, equality with the output over in-scope records only, no out-of-scope member named (JSON-escaped), and no raw personal data or seeded injection marker. One case (`GW-RR-04`) pins a known limit. Four seeded defects, applied by changing the workbench's input or output rather than its code, must each fail a named check in their category. `eval-lab growth-workbench` writes `growth_workbench_eval.json` with the git SHA, dirty state, `allow_dirty` and a SHA-256 of the cases and datasets, and exits non-zero on a failure, on a dirty tree unless `--allow-dirty`, and on an unknown commit always; CI runs it.

**Consequences.** Visits at other clubs are not counted, so cross-club members look inactive, and new members who never came score low (`GW-RR-04`). Expected results on the generated members were recorded from the implementation and checked only for scope; those on the probe members were worked out by hand from the rules. The scope and personal-data checks reuse the workbench's own club rule and `find_pii`, so they catch a bypass, not a change to the rule or a pattern both miss. Cohort suppression below 5 members hides small rows only: totals are still shown, so a single hidden row can be worked out by subtraction. Scope guarantees cover what is returned, not timing. The role and club are simulated and not authenticated.
