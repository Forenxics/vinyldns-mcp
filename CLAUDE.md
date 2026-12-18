# Working agreement for Claude in this repository

## Twin review (required for all work)

The owner's standing instruction: every piece of work gets an independent
**twin** that challenges the author's decisions, and the author challenges the
twin's findings in turn, so together they reach the best result.

How it works:

1. **Author** (the main session) states the key decisions behind a change:
   design choices, defaults, trade-offs and what was deliberately left out.
2. **Twin** (a separate, independent agent with read-only access) reviews the
   code and those decisions. For each one it says AGREE, DISAGREE or IMPROVE
   with evidence (file:line, VinylDNS source or API behaviour), and looks for
   defects the author didn't list.
3. **Author challenges the twin**: every finding is verified against the code,
   tests or the live API before it is accepted. Wrong or speculative findings
   are rejected with the reason; real ones are fixed.
4. If the author disagrees with a finding, the author sends the disagreement,
   with its evidence, back to the twin once. The twin's second answer is final:
   any point still open after it goes to the owner with both positions.
5. The PR description records the twin review: what was challenged, what
   changed, and what was rejected and why.

When to run it:

- Before opening a PR for code or workflow changes: always.
- For plans and designs (e.g. a new tool's interface): before implementing.
- Docs-only and tracking-only changes: a light review of accuracy is enough.

## Project conventions

- Read `docs/PROJECT_STATUS.md` and `docs/TASKS.md` first; update both at the end
  of every working session (task stages: Waiting, Started, In progress, Testing,
  Completed).
- Every change goes through a branch and a PR; CI must be green before merging.
  If GitHub cancels the macOS job for lack of a runner, the macOS checks can be
  run on a NoMac Mac instead, with the owner's agreement. Record that run in the
  PR (commit, commands, results, cost), because GitHub's own macOS check stays red.
- Before pushing: `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`,
  `cargo test --locked`; for workflow changes also `actionlint`.
- Behaviour that depends on VinylDNS is also tested live against the quickstart
  (`scripts/smoke_test*.py`, see `docs/DEVELOPMENT.md`).
- Keep `CHANGELOG.md` (Keep a Changelog) and the docs in `docs/` current with
  every change.
