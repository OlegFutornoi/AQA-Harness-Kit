---
name: verification-before-completion
description: Require fresh verification command execution and confirmed output before claiming work is complete, fixed, or passing.
---

# Verification Before Completion

**Evidence before assertions — always.**

1. Never claim tests pass, lint is clean, or a bug is fixed without running the exact verification command **after** your last edit.
2. Minimum gate before reporting completion:
   - `npm run verify` (format check + lint + typecheck + `audit:tests`)
   - Relevant targeted spec run (or `npm run eval:harness` for harness changes)
3. Report exact command names and pass/fail counts observed in stdout/stderr. If a check could not run (e.g., offline env or no mobile device attached), state that explicitly.
