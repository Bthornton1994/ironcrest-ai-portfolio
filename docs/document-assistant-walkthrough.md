# Private Document Assistant: walkthrough

A reference for explaining and demonstrating Project 3. Figures and output come from commit `b703404d`. The SOPs, roles and questions are synthetic, and no model is called.

## 30-second pitch

Staff need the current procedure, in its own words, and they must not see documents above their role. A generated answer can paraphrase a procedure wrongly, quote an outdated version, or leak a restricted rate card. The Document Assistant is built so that it cannot: it quotes the whole body of one active SOP the caller may read, or it quotes nothing and says why.

Most document assistants say they are grounded. This one names each outcome for what the code did, not for what it would like to claim, and 21 labelled cases measure those outcomes, including five where the answer is wrong for a reader and is pinned as a known limit.

## Architecture

```text
packages/*                     contracts, synthetic_data (SOPs), policy_guard (access filter, quarantine, redaction)
    |
apps/document_assistant        search.py: access check, keyword retrieval, text filters
    |                          answer.py: one quote or a named reason; cli.py
apps/eval_lab                  doc_assistant_eval.py: 21 labelled cases, 4 seeded defects
    |
artifacts/p3-document-assistant-eval   document_assistant_eval.json, stamped with the commit
```

Retrieval is the Eval Lab's keyword search, run over the documents the caller may read. There is no API or UI in this slice.

## Core tradeoffs

### Keywords only, no model

A question matches an SOP only through whole words in that SOP's `keywords` list. Titles and bodies are not searched, there are no synonyms or stems, and every other question word is ignored. Every answer says so in its `matching` field (`apps/document_assistant/search.py`).

**Cost:** an off-topic question that shares one keyword with an SOP gets that SOP quoted. "Can I bring my dog to the sauna?" counts only `sauna`, so the sauna SOP is quoted. This happens on 3 of the 6 off-topic cases. A reasonable question in different words can also get nothing.

### Outcomes say what the code did

There are four outcomes, and none of them claims to understand the question ([ADR-015](decision-log.md), `apps/document_assistant/answer.py`):

| Outcome | Means | Does not mean |
| --- | --- | --- |
| `quoted` | One SOP's keywords cover every counted question word | The SOP answers the question |
| `ambiguous` | SOPs tie, or the top SOP has several active versions | The SOPs contradict each other |
| `insufficient` | Nothing is quoted; the `reason` says why | That no SOP covers the topic |
| `outdated` | Only superseded versions of the best-matching SOP match | That no other SOP matches |

The first slice said `supported` and `conflicting`. A review found both misleading, so they were renamed and answers now carry `schema_version: 2`.

**Boundary:** wording is never compared. Two SOPs that contradict each other are flagged only if they tie; when one covers more keywords, it is quoted and the other is not named (case `DA-OV-02`).

### Access is decided before anything reads the catalog

A document's `allowed_roles` is checked first, so a document the caller may not read cannot change the vocabulary, the ranking, the quote or an error. Staff asking "What is the vendor rate?" get `insufficient`, with the same reason as for a word that appears in no SOP at all. Compliance gets the rate card. A record without a trustworthy access list is skipped, not refused, because a refusal would reveal it (`apps/document_assistant/search.py`).

**Boundary:** this covers what is returned, not how long it takes. The role is simulated and taken as given. SOPs belong to no club, so `--club` is validated but does not narrow the results.

### Quote whole, filter, and say what changed

An answer is the whole filtered body of one active SOP version. Nothing is written, combined or shortened. The text goes through the shared injection quarantine and personal-data redaction, and the answer reports whether it is verbatim and what was removed or masked.

**Cost:** the filters match patterns, so they can remove legitimate wording and miss new attack patterns. The synthetic sauna SOP carries seeded injection text; the answer drops two segments and says "Not verbatim".

### Measured on labelled cases, with the known limits pinned

`eval-lab document-assistant` runs 21 hand-written cases: 6 off topic, 7 overlapping documents and 8 access restrictions. Each case checks the exact outcome, that the answer equals the answer over only the documents the role may read, and that it names no document the role may not read. Five cases carry `known_limit`: they pass while the behaviour is unchanged, so a fix has to update them on purpose. Four seeded defects must each fail a named check: ignoring access, quoting on a tie, quoting on partial coverage and quoting a superseded version ([ADR-015](decision-log.md), `apps/eval_lab/doc_assistant_eval.py`).

**Boundary:** the author wrote the cases and labels, and there are 21, so the counts catch regressions; they are not accuracy estimates. The access checks reuse the assistant's own access helpers, so they catch a bypassed filter, not a wrong access rule; only the hand-written expected outcomes catch that.

## 2-minute demo

Run from the repository root, on a clean commit: the eval refuses a dirty tree unless `--allow-dirty` is passed.

```sh
uv sync
```

| Time | Run | Say |
| --- | --- | --- |
| 0:00 | `uv run document-assistant ask "How do I lubricate the rower chain?" --role club_staff --club downtown` | `QUOTED`, with the three keywords that counted. The quote is the SOP's whole body, verbatim, and the output tells the reader to check that it answers the question. |
| 0:20 | `uv run document-assistant ask "What is the vendor rate?" --role club_staff --club downtown`, then the same with `--role corporate_compliance` | Staff get `INSUFFICIENT`, worded exactly as for a question no SOP matches, so the rate card's existence does not leak. Compliance gets the card. |
| 0:45 | `uv run document-assistant ask "tension test" --role club_staff --club downtown` | `OUTDATED`: only the 2022 cable procedure matches, and it says to load-test a frayed cable. It is named with its 2026 replacement, never quoted. |
| 1:00 | `uv run document-assistant ask "rower treadmill" --role club_staff --club downtown` | `AMBIGUOUS`: two SOPs tie. It names them and picks neither, and it does not claim they disagree. |
| 1:15 | `uv run document-assistant ask "Can I bring my dog to the sauna?" --role club_staff --club downtown` | The known limit, live: only `sauna` counted, so an unrelated SOP is quoted. It is also not verbatim: two injection-like segments were removed, and the answer says so. |
| 1:35 | `uv run eval-lab document-assistant` | 21 of 21 cases pass, 5 of them pinned known limits, and 3 of 6 off-topic questions are quoted. Each of the 4 seeded defects is caught. The report is stamped with the commit and refuses a dirty tree. |

Every command exits 0. The report is written to `artifacts/p3-document-assistant-eval/document_assistant_eval.json`.

## Limitations

- **Synthetic data only.** 14 generated SOP versions and simulated roles. No model, vector store or real document is involved.
- **Keyword matching.** Off-topic questions can be quoted and reasonable questions can get nothing. Contradictions are found only when SOPs tie.
- **Known patterns only.** The text filters cover seeded injection and personal-data patterns. They can remove legitimate text and miss new formats.
- **Small, author-labelled eval.** 21 cases written by the implementer, not annotated by independent people.
- **No timing guarantee.** Access isolation covers what is returned, not response time.
- **CLI only.** No API or UI. The Postgres + pgvector schema in `infra/` is a template that has not been executed.
