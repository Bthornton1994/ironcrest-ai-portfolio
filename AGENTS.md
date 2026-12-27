# AGENTS.md

Operating rules for humans and coding agents working in this repository.

## Directives

- Cut taglines, helper text and secondary labels. If a screen needs them to make sense, fix the layout.
- Make the best decision that will elevate all three: the user experience (UX), developer experience (DX), and agent experience (AX) always, without breaking anything.

## Repository rules

- All data is 100% synthetic. Ironcrest Athletic and its clubs (`downtown`, `westside`, `harbor`) are fictional. Never add real people, members, vendors or credentials.
- Security is enforced in code (`packages/policy_guard`), never by prompt text alone.
- No live paid model calls in tests or the default CLI. The live adapter boundary (`ModelAdapter`) stays opt-in.
- Tracked text files use LF line endings only; `tests/test_line_endings.py` fails on any CR byte in text files (verified PNG binaries are exempt).
- Regenerate datasets with `uv run eval-lab build-datasets`; never hand-edit the JSON. A dataset change needs a version bump and a fresh `MANIFEST.json`.
- Run `uv run pytest -q`, `uv run eval-lab run`, `uv run eval-lab prove-gates`, `uv run eval-lab document-assistant` and `uv run eval-lab growth-workbench` before proposing a change.

## Adversarial Audit & Quantified Win-Hunt Protocol

Applies to: slop audits, performance/cost hunts, CI speedups, and tool-call or compute optimization passes.

1. **Baseline first ("no number, no theory").** Record wall time, memory/CPU, query count, or failure rate before proposing any change.
2. **Devil's-advocate gate.** Before deleting code or shipping an optimization, a second agent MUST try to disprove the finding — checking dynamic imports, config, entry points, build scripts, forks, and stress conditions (huge accounts, slow networks, dropped connections). Only surviving items proceed.
3. **Isolated PR with mandatory 3-field header.** Put each surviving win in its own small worktree/PR with this header at the top of the PR description:
   - **Immediate delta:** `<before> -> <after>` (`% reduction`)
   - **Projected 30-day savings:** `<time / $ estimate>`
   - **Merge risk:** `low | medium | high` (if `medium` or `high`, run a follow-up pass to de-risk before review)
4. **Stop rule.** Halt after two consecutive audit rounds yield no worthwhile low-risk wins.
5. **Approval rule.** Never auto-merge (especially billing, auth, migrations, or data deletion). All merges await Bryant's explicit approval.
