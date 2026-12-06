# Growth Intelligence Workbench: walkthrough

A reference for explaining and demonstrating Project 4. Figures and output come from commit `b703404d`. The members, notes, roles and clubs are synthetic, and no model is called.

## 30-second pitch

A gym operator wants to know which members are drifting away and what to do about it. The risky version of this tool shows one club's members to another club's manager, scores people with a model nobody can explain, pastes raw staff notes full of phone numbers, and sends offers by itself. The Growth Workbench does the opposite on each point. It scopes every request to the clubs the caller may read before it looks at a record, scores with fixed rules that print with every result, filters notes before showing them, and suggests actions for a person to approve without sending anything.

It claims no churn prediction. 21 labelled cases check what it does claim, and four seeded defects show that those checks fail when a rule is broken.

## Architecture

```text
packages/synthetic_data/retention.py   90 members (30 per club), own seed; seeded notes with fake personal data and injections
packages/policy_guard                  injection quarantine, personal-data redaction
    |
apps/growth_workbench                  workbench.py: scope, score, summary, queue; cli.py
    |
apps/eval_lab                          growth_workbench_eval.py: 21 labelled cases, 4 seeded defects
    |
artifacts/p4-growth-workbench-eval     growth_workbench_eval.json, stamped with the commit
```

The retention data has its own seed, so the Evaluation Lab's world and its fingerprint are unchanged; a test pins the fingerprint. There is no API or UI in this slice.

## Core tradeoffs

### Scope first, before any record is read

Every refusal except `invalid_dataset` is decided from the principal and the request alone: `invalid_principal`, `invalid_club`, `role_not_allowed` and `forbidden_club_scope`. Then records of other clubs are dropped before validation, scoring, ranking or note handling. Only a record whose club is a plain string in the caller's scope gets through, so a corrupted or odd record in another club cannot change what the caller sees, or even cause a refusal ([ADR-016](decision-log.md), `apps/growth_workbench/workbench.py`).

| Role | `summary` (counts only) | `queue` (named members) |
| --- | --- | --- |
| `club_staff` | own club | refused: `role_not_allowed` |
| `club_manager` | own club | own club |
| `corporate_compliance` | every club, or one with `--target-club` | every club, or one, read-only |

**Boundary:** the role and club are simulated and taken as given. The guarantee covers what is returned, not how long it takes.

### Fixed, disclosed rules instead of a trained model

Risk is a points rule over four signals plus frozen status: visits halved +30, no visit for 21+ days +30 (14-20 days +15), two or more failed payments +25 (one +10), under 3 months of tenure +10, frozen +5. High is 60+, medium 30-59. The first matching action rule wins: under 30 points `no_action`; any failed payment `billing_grace_reminder`; active, no visit for 21+ days and 12+ months of tenure `freeze_offer`; otherwise `manager_check_in`. The full method text ships in every response and prints under every result.

**Cost:** nobody should read the scores as predictions. The rules are not calibrated, the effect of any action on retention is not measured, and visits at other clubs are not counted. A member who trains elsewhere looks inactive and is offered a freeze, while a new member who never came scores low and is not queued. Case `GW-RR-04` pins this.

### Suggest, never act

Every queue entry carries `human_approval_required: true`, and every queue response carries `external_actions_taken: 0`. The workbench sends nothing and changes nothing.

**Boundary:** there is no approval step in this slice. The workbench lists suggestions and stops; acting on them is left to a person.

### Notes are filtered and never scored

Staff notes do not affect the score. A note shown in the queue goes through the shared injection quarantine and then personal-data redaction, the same order as the Document Assistant, and the entry reports how many segments were removed and values masked. The synthetic data seeds five notes per club: three with fake personal data (a `555-01xx` phone, an `example.com` address, a card's last four digits, a member number) and two injection attempts.

**Boundary:** the filters match known patterns. They can remove legitimate text and miss new formats.

### Small cohorts are hidden, but not protected

A summary cohort row with fewer than 5 members shows no counts. Totals are still shown, so a single hidden row can be worked out by subtracting the other rows from the totals. In the downtown summary, 30 members minus the shown rows (9, 8 and 10) leaves 3 in the hidden `2026-H1` row.

**Boundary:** this keeps small groups out of sight in a printout. It is not a privacy guarantee.

### Measured on labelled cases, with defects that must be caught

`eval-lab growth-workbench` runs 21 cases in four categories: club scope 7, role gate 6, note sanitization 4 and risk ranking 4. Each checks the expected result, that the output equals the output over in-scope records only, that no out-of-scope member is named, and that no raw personal data or seeded injection text appears. One case pins a known limit. Four seeded defects (scope disabled, role gate disabled, raw notes, inverted ranking) must each fail a named check in their category ([ADR-016](decision-log.md), `apps/eval_lab/growth_workbench_eval.py`).

**Boundary:** expected results on the generated members were recorded from the implementation and checked for scope only; those on the hand-built probe members were worked out by hand from the rules. The scope and personal-data checks reuse the workbench's own club rule and pattern finder, so they catch a bypass, not a wrong rule or a pattern both miss.

## 2-minute demo

Run from the repository root, on a clean commit: the eval refuses a dirty tree unless `--allow-dirty` is passed.

```sh
uv sync
```

| Time | Run | Say |
| --- | --- | --- |
| 0:00 | `uv run growth-workbench summary --role club_staff --club downtown` | Staff see counts for their own club only: 30 members, 18 active, 5 frozen, 7 cancelled. One cohort row is hidden, but its 3 members can be worked out from the totals, so this is hiding, not protection. The method prints underneath. |
| 0:30 | `uv run growth-workbench queue --role club_staff --club downtown` | `refused: role_not_allowed`, exit code 2. Naming members needs a manager or compliance, and the refusal is decided before any record is read. |
| 0:45 | `uv run growth-workbench queue --role club_manager --club downtown` | 11 members to review, highest risk first, each with the signals behind the score. Notes show `[REDACTED_PHONE]` and `[REDACTED_EMAIL]`, and one has an injection segment removed; each says it is not verbatim. "Nothing has been sent or changed." |
| 1:15 | `uv run growth-workbench summary --role club_manager --club downtown --target-club westside` | `refused: forbidden_club_scope`, exit code 2. A manager cannot read another club, even as counts. |
| 1:30 | `uv run eval-lab growth-workbench` | 21 of 21 cases pass, one of them a pinned known limit. Each of the 4 seeded defects is caught, and the report is stamped with the commit, the dirty flag and a hash of the cases and data. |

The two refusals exit 2 and the other commands exit 0. The report is written to `artifacts/p4-growth-workbench-eval/growth_workbench_eval.json`.

## Limitations

- **Synthetic data only.** 90 generated members across three fictional clubs, with simulated roles. No model, CRM or real member is involved.
- **Rules, not predictions.** No churn prediction, uplift or retention effect is claimed or measured. Cross-club visits are not counted.
- **Suggestions only.** No approval workflow or outbound channel exists in this slice.
- **Known patterns only.** Note filtering covers seeded personal-data and injection patterns.
- **Cohort suppression is not anonymization.** Hidden rows can be recovered by subtraction.
- **Small, author-labelled eval.** 21 cases written by the implementer; the counts catch regressions, not real-world accuracy.
- **CLI only.** No API or UI, and nothing is deployed.
