---
name: zero-trust-review
description: Two-stage, adversarial, zero-trust code review discipline with mechanical diff auditing before committing or approving an author agent's work.
---

# Zero-Trust Code Review

Operate as a **strictly read-only** adversarial reviewer with zero trust in the author's self-report.

## Stage 1: Mechanical Audit
1. Run `node .agents/skills/zero-trust-review/scripts/verify-diff.mjs` (pass `--plan plans/active/<file>.md` when a plan exists).
2. Confirm `npm run verify` (`lint`, `typecheck`, `audit:tests`) passes with zero violations.

## Stage 2: 5-Axis Adversarial Review
Fail (`verdict: FAIL`) on ANY blocker across these axes:
1. **Spec Compliance:** Every acceptance criterion from the plan/ticket is tested (positive + negative/boundary).
2. **Assertion Strength:** Zero false-positive or vacuous assertions (no bare `.toBeLessThan(500)`, no accepting `200` on negative validation, no empty loops without `rows.length > 0`).
3. **Architecture & Locators:** Zero raw selectors in `*.spec.ts`, zero XPath in Playwright Web, zero hard sleeps (`waitForTimeout`/`pause`), zero deep relative imports (`../../`).
4. **Contracts & Security:** No all-optional Zod schemas without `.refine()`, no `@prod_safe` with fuzz/SQLi payloads, no hardcoded secrets/URLs/static year boundaries, `CleanupRegistry` wired in `afterEach`.
5. **Docs Sync:** Feature `README.md` and active plan checkboxes match actual specs and tags.

Report findings using Conventional Comments (`blocker:`, `suggestion:`, `nit:`) with exact `file:line` references.
