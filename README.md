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

### 3. Runtime Guards (`PreToolUse` / `Stop`) & Evidence-Based Plan Closure
- `scripts/pre-tool-guard.mjs` + `.agents/hooks.json` — blocks `PROD` tests without `ALLOW_PROD_TESTS=1`, pre-commit bypasses (`--no-verify`, `-n`, `HUSKY=0`), destructive `rm -rf`, `.env` exfiltration, hardcoded secrets, oversized reads (`>80KB` without line range), and marking plans `Done` without `evidence.json`.
- `scripts/stop-guard.mjs` — automatically runs `audit-tests.mjs --changed` on turn completion (5s timeout, retry circuit-breaker) and forces fixes before final response.
- `scripts/verify-plan-closure.mjs` — enforces in `pre-commit` that closed plans reference a real `PASSED` `evidence.json` (`playwright.flaky === 0`).

### 4. Knowledge Cache, 5-Axis Model Router & Closed-Loop Observability
- `scripts/knowledge-cache.mjs` — `ui-atlas` & `api-atlas` JSON slices in `.agents/knowledge/` validated by TTL + SHA-256 hash, auto-invalidated on Playwright selector failures.
- `scripts/route-model.mjs` — 5-axis task router (`Reasoning`, `BlastRadius`, `VerificationCost`, `Ambiguity`, `FanOut`) with Hardest-Dimension Overrides + automatic `429 / RESOURCE_EXHAUSTED` quota failover in `qa-orchestrator.py`.
- `scripts/orchestrator-memory.mjs` — aggregates recurring reviewer blockers & flakes and injects them into Phase 0/1.
- `scripts/orchestrator-metrics.mjs` — Pass@1 rate, round counts, and phase latency telemetry.
- `scripts/flake-tracker.mjs` — rolling flake-rate and quarantine tracker.
- `scripts/gc-hygiene.mjs` — scans for stale plans, stale OpenAPI caches, and orphan temp folders (`--fix` auto-archives completed plans older than 7 days).
- `scripts/eval-harness.mjs` — offline adversarial benchmark verifying the harness itself works (`26/26` checks, incl. installer E2E).
- `scripts/harness-doctor.mjs` — strict config schema validator (catches key typos/bad enums) & environment doctor.
- `scripts/compact-run.mjs` — token-efficient wrapper for noisy test runners.

### 5. Ready-to-Use Toolchain, Pre-Commit, CI & MCP
- **Toolchain (`templates/toolchain/`):** ESLint v9 flat config (blocks `../../` deep relative imports & `any`), Prettier, strict `tsconfig.base.json` with `@shared/*`, `@tests/*`, `@config/*`, `dev-dependencies.json`, `package.scripts.json`.
- **Pre-Commit (`.husky/pre-commit`):** secret/token scan + `.env` block + `verify-plan-closure.mjs` + `npm run verify`.
- **Manual CI (`templates/ci/aqa-ci.yml`):** `workflow_dispatch` only by default (never burns CI minutes unexpectedly).
- **Portable MCP (`templates/mcp_config.json`):** `playwright`, `responsively`, `context7`, `headroom`, plus optional `perplexity` & `firecrawl` via `${ENV_VAR}` (zero hardcoded keys).

---

## Quick Start — Auto-Setup (100% Free, Zero Manual Config)

You do **not** need to configure anything manually to start. `install.sh` + the `adopt-aqa-harness` skill auto-configure the entire repository for you (100% free, local, zero external paid services required).

### Step 1: Run `install.sh` in your target AQA repository
```bash
git clone --depth 1 https://github.com/<your-org>/aqa-harness-kit.git /tmp/aqa-kit \
  && /tmp/aqa-kit/install.sh . \
  && rm -rf /tmp/aqa-kit
```

> **Safe by default:** `install.sh` NEVER overwrites existing files. Any colliding files (`AGENTS.md`, `.agents/mcp_config.json`, existing skills/agents/rules) are preserved and the kit's reference versions are staged into `.agents/.kit-incoming/` for safe 3-way merge.

### Step 2: Let the Adoption Skill (`adopt-aqa-harness`) Auto-Configure Your Repo
Open your AI agent and paste the matching prompt from [`BOOTSTRAP_PROMPT.md`](BOOTSTRAP_PROMPT.md):
- **New project (Greenfield):** asks 3 short questions → auto-generates `aqa-harness.config.json`, `AGENTS.md`, `.agents/`, `package.json`, ESLint/Prettier/tsconfig, Husky, CI → runs `npm run verify` & `npm run eval:harness`.
- **Existing project (Brownfield):** audits your repo against [`AQA_BLUEPRINT.md`](AQA_BLUEPRINT.md) → classifies existing skills/agents/configs into **KEEP / MERGE / ADD / CONFLICT** → writes `plans/active/adopt-aqa-harness.md` → applies changes only after your approval.

### Step 3: Verify Installation
```bash
node scripts/eval-harness.mjs
```
Expected output: `26/26 passed` (or `25/25` inside target repos without `install.sh`). You are ready to run the orchestrator — no extra setup required.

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
| `models.*` | Per-phase model routing (`grounding`, `author`, `author_fix`, `reviewer`: `inherit`, `flash_lite`, `flash`, `pro`) |
| `budgets.*` | Hard run limits (`maxWallSeconds`, `maxEstimatedTokens`, `maxCostUsd`) |
| `sandbox.*` | Local Phase 2 gate isolation (`mode`: `local` or `docker`, `dockerImage`, `readonlyGate`, `network`) |
| `telemetry.*` | Optional OTLP trace export (`otlpEndpoint`) and shared memory sync (`memorySyncUrl`) |
| `commands.verify` | Primary deterministic gate command (default: `npm run verify`) |
| `commands.preGateSync` | Optional sync commands run before verify (e.g., test registry, wiki) |
| `commands.infraTests` | Optional framework self-tests command |
| `commands.mutationCheck` | Optional schema mutation gate command |
| `commands.affectedSelector` | Optional heuristic affected-spec selector returning JSON |
| `openapi.caches` & `commands.openapiSync` | Optional OpenAPI spec cache paths & refresh command |
| `audit.*` | Scan roots, extra fuzz tokens, table selector regex for `audit-tests.mjs` |
| `tags.*` | 3-axis tag taxonomy (`productTags`, `suiteTags`, `safetyTags`) |
| `hooks.*` | Runtime guard thresholds (`maxReadBytes`, `maxReadLines`, `protectedPaths`, `stopGuardTimeoutMs`, `stopGuardMaxRetries`) |
| `knowledge.*` | Knowledge cache settings (`cacheDir`, `ttlHours`, `uiSources`, `apiSources`) |
| `routing.*` | 5-axis model router toggle (`enabled`, `defaultTier`) |
| `gates.playwright.*` | Strict Playwright JSON concurrency gate (`repeatEach`, `workers`, `reportPath`) |

---

## Enterprise & Team Mode (Optional)

Everything works locally out of the box with zero external services. When scaling across a team or CI, enable any of the following opt-in adapters via `aqa-harness.config.json` or environment variables:

### 1. OTLP Trace Export & Shared Team Memory
Export OpenTelemetry GenAI spans (`v1/traces` with phase timings, model tiers, and token/cost usage) to Grafana Tempo, Datadog, or Jaeger:
```bash
# Quick local Jaeger collector
docker run -d --name jaeger -p 16686:16686 -p 4318:4318 jaegertracing/all-in-one:latest

# Point the orchestrator at it (or set telemetry.otlpEndpoint in aqa-harness.config.json)
export OTEL_EXPORTER_OTLP_ENDPOINT="http://localhost:4318"
```
To share recurring blocker memory across CI and teammates, also set `AQA_MEMORY_SYNC_URL` (and optional `AQA_MEMORY_SYNC_TOKEN`) or `telemetry.memorySyncUrl`.

### 2. HMAC-SHA256 Signed Evidence Bundles
By default `evidence.json` includes a `SHA-256` integrity checksum. To make evidence bundles tamper-proof for CI/PR gates, set a secret HMAC key in your shell or CI secrets:
```bash
export AQA_EVIDENCE_HMAC_KEY="$(openssl rand -hex 32)"
```
Verify any bundle in CI before merge:
```bash
python3 -c "import json, pathlib, importlib.util; s=importlib.util.spec_from_file_location('c','scripts/orchestrator_core.py'); c=importlib.util.module_from_spec(s); s.loader.exec_module(c); assert c.verify_evidence_bundle(json.loads(pathlib.Path('logs/orchestrator/<run_id>/evidence.json').read_text()))"
```

### 3. E2E LLM Golden-Set Benchmark
Measure `qa-reviewer` quality (**Recall**, **Precision**, **False Positive Rate**, **Blocker Code Accuracy**) whenever you change prompts or switch models:
1. Copy [`evals/golden-tasks.example.json`](evals/golden-tasks.example.json) to `evals/golden-tasks.json` and add real PASS/FAIL diff cases from your repo.
2. Run your reviewer over the cases and save outputs (`[{ "id", "verdict", "blockers" }]`) to `logs/llm-eval-results.json`.
3. Score and enforce quality thresholds:
```bash
# Offline schema & scorer dry-run (0 LLM tokens)
node scripts/eval-llm-benchmark.mjs --mode=dry-run

# Score real reviewer predictions (exits 1 if quality regresses)
node scripts/eval-llm-benchmark.mjs \
  --golden=evals/golden-tasks.json \
  --results=logs/llm-eval-results.json \
  --min-recall=0.90 \
  --max-fpr=0.10
```

### 4. Local Docker Sandbox for Phase 2 Code Gate
Run deterministic verification (`npm run verify`, AST audits) inside an isolated, network-disabled, read-only container:
```bash
docker build -f templates/Dockerfile.gate -t aqa-gate-sandbox:local .
```
Then set `"sandbox": { "mode": "docker", "dockerImage": "aqa-gate-sandbox:local", "readonlyGate": true, "network": "none" }` in `aqa-harness.config.json`.

---

## npm Scripts Added by the Kit

| Script | Description |
| --- | --- |
| `npm run verify` | Full static gate: `format:check` + `lint` + `typecheck` + `audit:tests` |
| `npm run audit:tests` | TypeScript AST anti-cheat auditor (11 rules) |
| `npm run audit:changed` | AST anti-cheat auditor on changed/untracked TS/MJS files only |
| `npm run eval:harness` | Offline adversarial self-test of orchestrator core, guards & AST rules |
| `npm run memory:brief` | Print closed-loop memory brief of recurring blockers & flakes |
| `npm run report:orchestrator` | Pass@1, round count, and latency telemetry report |
| `npm run report:flakes` | Rolling flake-rate & quarantine report |
| `npm run gc:check` | Hygiene check for stale plans, caches, and orphan temp dirs |
| `npm run gc:fix` | Hygiene check + auto-archive completed plans older than 7 days |
| `npm run knowledge:stats` | Show `ui-atlas` and `api-atlas` cache freshness statistics |
| `npm run plan:verify-closure` | Verify staged closed plans have valid `evidence.json` |
| `npm run harness:doctor` | Validate `aqa-harness.config.json` schema & runtime environment |
| `npm run run:compact -- <cmd>` | Token-efficient wrapper for verbose test output |

---

## What Changed (Enterprise Harness Upgrade)

- **Runtime `PreToolUse` / `Stop` Hooks:** Added `templates/hooks.json`, `core/pre-tool-guard.mjs`, `core/stop-guard.mjs`, and `--changed` mode in `core/audit-tests.mjs` to enforce safety rules on every tool call even outside the orchestrator.
- **Self-Updating Knowledge Cache:** Added `core/knowledge-cache.mjs` (`ui-atlas` + `api-atlas` with TTL + SHA-256 validation) and automatic `ui-atlas` invalidation in `qa-orchestrator.py` on Playwright selector failures.
- **5-Axis Model Router & Quota Failover:** Added `core/route-model.mjs` and automatic `429 / RESOURCE_EXHAUSTED` fallback (`preferred -> inherit -> pro -> flash` with backoff/jitter) in `qa-orchestrator.py`.
- **Strict Playwright JSON Concurrency Gate:** Updated `qa-orchestrator.py` and `orchestrator_core.py` to parse Playwright JSON reports strictly (`failed == 0 && flaky == 0 && passed > 0`) and include `playwright`, `gates`, and `review` fields in `evidence.json`.
- **Evidence-Based Plan Closure & GC Auto-Archive:** Added `core/verify-plan-closure.mjs`, integrated it into `templates/toolchain/pre-commit`, and added `--fix` to `core/gc-hygiene.mjs` to archive completed plans older than 7 days.
- **Expanded Offline Eval Suite & Kit Self-CI:** Extended `core/eval-harness.mjs` to **26** deterministic checks (including `install.sh` greenfield/brownfield E2E), added `.github/workflows/kit-ci.yml`, shared `core/security-policy.json`, `core/harness-doctor.mjs`, TypeScript AST parsing in `core/knowledge-cache.mjs`, and `INFRA_ENV_ERROR` / `PRODUCT_BUG_SUSPECTED` failure classification in `qa-orchestrator.py`.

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
