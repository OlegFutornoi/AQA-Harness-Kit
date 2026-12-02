# AQA Harness Kit — Zero-Trust QA Orchestrator & Engineering System

A **project-agnostic, production-ready AQA engineering harness** that turns any new or existing QA automation repository (API, Web Playwright, Mobile Appium/WDIO, E2E) into a Zero-Trust, self-verifying test automation system.

Install it from GitHub in **one command** — zero hardcoded project names, zero overwritten user files.

---

## What Is Inside & How It Works

### 1. The 4-Phase Zero-Trust Orchestrator (`scripts/qa-orchestrator.py`)
Every non-trivial task runs through a strict, closed-loop pipeline driven by `aqa-harness.config.json`:

```text
  [task ...] (FULL mode)                     [feat ...] (LITE mode)
       │                                           │
       ▼                                           ▼
  Phase 0: Grounding Critic (Read-Only)       Direct Author Edit
  • OpenAPI freshness + closed-loop memory         │
  • Context7 / Playwright MCP verification         ▼
  • Git digest guard (0 file mutations)       npm run verify
       │ (GO)                                      │
       ▼                                           ▼
  Phase 1: Author (Single or Parallel Fan-Out)    DONE
  • Path-claim collision guard
  • Fresh context rotation per round
       │
       ▼
  Phase 2: Deterministic Code Gate
  • Format + ESLint + TypeScript + AST audit-tests.mjs
  • verify-diff.mjs (--plan)
  • Optional: Schema mutation gate & affected specs
       │
       ▼
  Phase 3: Independent Adversarial Reviewer (Read-Only)
  • Zero-truncation smart diff manifest
  • Git digest guard (0 file mutations)
  • Two-Strike circuit breaker on repeated failures
  • OTel trace.json + SHA-256 signed evidence.json/.md
```

### 2. Mechanical Anti-Cheat Guardrails (`scripts/audit-tests.mjs`)
Uses the TypeScript Compiler API to mechanically block common AI & human QA anti-patterns:
- `NO_HARD_SLEEP` — bans `page.waitForTimeout()`, `driver.pause()`, `browser.pause()`.
- `NO_BARE_LT_500` — bans bare `expect(status).toBeLessThan(500)` without exact status assertions.
- `NO_ALL_OPTIONAL_ZOD` — bans 100% optional Zod schemas without `.refine()`.
- `NO_RAW_LOCATORS_IN_WEB_SPEC` & `NO_XPATH_IN_WEB` — enforces Page Objects and semantic Playwright locators.
- `NO_UNSCOPED_TABLE_ROWS_IN_WEB` — prevents cross-table selector leaks.
- `NO_RAW_FETCH_WITHOUT_TIMEOUT` — requires `AbortSignal.timeout(...)` outside `HttpClient`.
- `NO_PROD_SAFE_FUZZ` — prevents fuzz/SQLi/XSS payloads inside `@prod_safe` specs.
- `NO_HARDCODED_YEAR_DATES` — bans static `'2026-01-01'` / `'2026-12-31'` date windows.
- `NO_BARE_IS_EXISTING` & `NO_PROMISE_ALL_WDA` — prevents flaky Appium/WDA calls.

### 3. Closed-Loop Observability & Hygiene
- `scripts/orchestrator-memory.mjs` — aggregates recurring reviewer blockers & flakes and injects them into Phase 0/1.
- `scripts/orchestrator-metrics.mjs` — Pass@1 rate, round counts, and phase latency telemetry.
- `scripts/flake-tracker.mjs` — rolling flake-rate and quarantine tracker.
- `scripts/gc-hygiene.mjs` — scans for stale plans, stale OpenAPI caches, and orphan temp folders.
- `scripts/eval-harness.mjs` — offline adversarial benchmark verifying the harness itself works.
- `scripts/compact-run.mjs` — token-efficient wrapper for noisy test runners.

### 4. Ready-to-Use Toolchain, Pre-Commit, CI & MCP
- **Toolchain (`templates/toolchain/`):** ESLint v9 flat config (blocks `../../` deep relative imports & `any`), Prettier, strict `tsconfig.base.json` with `@shared/*`, `@tests/*`, `@config/*`, `dev-dependencies.json`, `package.scripts.json`.
- **Pre-Commit (`.husky/pre-commit`):** secret/token scan + `.env` block + `npm run verify`.
- **Manual CI (`templates/ci/aqa-ci.yml`):** `workflow_dispatch` only by default (never burns CI minutes unexpectedly).
- **Portable MCP (`templates/mcp_config.json`):** `playwright`, `responsively`, `context7`, `headroom`, plus optional `perplexity` & `firecrawl` via `${ENV_VAR}` (zero hardcoded keys).

---

## Quick Start — Install via Git

### Step 1: Run `install.sh` in your target AQA repository
```bash
git clone --depth 1 https://github.com/<your-org>/aqa-harness-kit.git /tmp/aqa-kit \
  && /tmp/aqa-kit/install.sh . \
  && rm -rf /tmp/aqa-kit
```

> **Safe by default:** `install.sh` NEVER overwrites existing files. Any colliding files (`AGENTS.md`, `.agents/mcp_config.json`, existing skills/agents/rules) are preserved and the kit's reference versions are staged into `.agents/.kit-incoming/` for safe 3-way merge.

### Step 2: Run the Adoption Skill (`adopt-aqa-harness`)
Open your AI agent and paste the matching prompt from [`BOOTSTRAP_PROMPT.md`](BOOTSTRAP_PROMPT.md):
- **New project (Greenfield):** asks 3 short questions → generates `aqa-harness.config.json`, `AGENTS.md`, `.agents/`, `package.json`, ESLint/Prettier/tsconfig, Husky, CI → runs `npm run verify` & `npm run eval:harness`.
- **Existing project (Brownfield):** audits your repo against [`AQA_BLUEPRINT.md`](AQA_BLUEPRINT.md) → classifies existing skills/agents/configs into **KEEP / MERGE / ADD / CONFLICT** → writes `plans/active/adopt-aqa-harness.md` → applies changes only after your approval.

### Updating Only the Core Engine Later
```bash
git clone --depth 1 https://github.com/<your-org>/aqa-harness-kit.git /tmp/aqa-kit \
  && /tmp/aqa-kit/install.sh . --update-core \
  && rm -rf /tmp/aqa-kit
```
`--update-core` updates **only** `scripts/` and never touches `.agents/`, `AGENTS.md`, or `aqa-harness.config.json`.

---

## Configuring `aqa-harness.config.json`

Every project customizes behavior in one file (`aqa-harness.config.json`):

| Key | Purpose |
| --- | --- |
| `projectName` | Project identifier used in orchestrator logs & evidence bundles |
| `stack.layers` | Enable/disable `api`, `web`, `mobile`, `e2e` |
| `paths.*` | Directory layout (`tests/`, `shared/`, `httpClientFile`, `plansDir`, `rules`) |
| `authors.default` / `valid` | Default author agent and allowed parallel worker agent names |
| `commands.verify` | Primary deterministic gate command (default: `npm run verify`) |
| `commands.preGateSync` | Optional sync commands run before verify (e.g., test registry, wiki) |
| `commands.infraTests` | Optional framework self-tests command |
| `commands.mutationCheck` | Optional schema mutation gate command |
| `commands.affectedSelector` | Optional heuristic affected-spec selector returning JSON |
| `openapi.caches` & `commands.openapiSync` | Optional OpenAPI spec cache paths & refresh command |
| `audit.*` | Scan roots, extra fuzz tokens, table selector regex for `audit-tests.mjs` |
| `tags.*` | 3-axis tag taxonomy (`productTags`, `suiteTags`, `safetyTags`) |

---

## npm Scripts Added by the Kit

| Script | Description |
| --- | --- |
| `npm run verify` | Full static gate: `format:check` + `lint` + `typecheck` + `audit:tests` |
| `npm run audit:tests` | TypeScript AST anti-cheat auditor (11 rules) |
| `npm run eval:harness` | Offline adversarial self-test of orchestrator core & AST rules |
| `npm run memory:brief` | Print closed-loop memory brief of recurring blockers & flakes |
| `npm run report:orchestrator` | Pass@1, round count, and latency telemetry report |
| `npm run report:flakes` | Rolling flake-rate & quarantine report |
| `npm run gc:check` | Hygiene check for stale plans, caches, and orphan temp dirs |
| `npm run run:compact -- <cmd>` | Token-efficient wrapper for verbose test output |

---

## Publishing Your Own Fork to GitHub

```bash
cd aqa-harness-kit
git init
git add .
git commit -m "feat: initial AQA Harness Kit v1"
git branch -M main
git remote add origin https://github.com/<your-org>/aqa-harness-kit.git
git push -u origin main
```
