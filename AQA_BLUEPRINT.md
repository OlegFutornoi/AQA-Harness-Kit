# AQA Blueprint — Reference Architecture for Zero-Trust QA Repositories

This document defines the canonical structure, quality gates, and conventions that any **AQA Harness Kit** repository should implement. The `adopt-aqa-harness` skill compares every target repository against this blueprint to perform **Greenfield scaffolding** or **Brownfield gap analysis**.

---

## 1. Maturity Tiers

| Tier | Scope | Required For |
| --- | --- | --- |
| **Core (Mandatory)** | Config manifest, `AGENTS.md`, coding guardrails, AST test auditor, Zero-Trust planner & reviewer, TypeScript/ESLint/Prettier, Husky pre-commit, manual CI | Every AQA project |
| **Recommended** | Portable MCP config, closed-loop memory + telemetry + flake tracker, `eval:harness`, positive/negative spec split, strict tag taxonomy | Team / multi-feature repos |
| **Optional (Profile-Based)** | OpenAPI cache & lookup, Zod schema mutation gate, affected-spec selector, Mobile (Appium/WDIO), E2E cross-system layer, auto-generated `wiki/` & test registry | Projects with those layers |

---

## 2. Canonical Directory Structure

```text
<repo-root>/
├── aqa-harness.config.json       # [Core] Single source of truth for paths, layers, commands, tags
├── AGENTS.md                     # [Core] Agent orchestration, stage routing, task/feat modes
├── .agents/
│   ├── mcp_config.json           # [Recommended] Portable MCP servers (no hardcoded secrets)
│   ├── hooks.json                # [Core] Runtime PreToolUse & Stop guard hooks
│   ├── knowledge/                # [Recommended] Auto-updated ui-atlas & api-atlas cache (.gitignored)
│   ├── rules/
│   │   ├── aqa-standards.md      # [Core] Architecture, locators, tags, env safety
│   │   └── coding-guardrails.md  # [Core] Anti-cheat rules enforced by AST auditor & reviewer
│   ├── agents/
│   │   ├── qa-planner.md         # [Core] Stage 1 Planner
│   │   ├── api-web-qa.md         # [Core if API/Web] Stage 2 Author
│   │   ├── mobile-qa.md          # [Optional if Mobile] Stage 2 Mobile Author
│   │   └── qa-reviewer.md        # [Core] Stage 4 Read-only Adversarial Reviewer
│   └── skills/
│       ├── adopt-aqa-harness/    # [Core] Greenfield/Brownfield setup & audit skill
│       ├── zero-trust-planning/  # [Core] Pre-plan grounding + verify-plan.mjs
│       ├── zero-trust-review/    # [Core] Adversarial review + verify-diff.mjs
│       ├── git-commit/           # [Core] Pre-commit quality & secret gates
│       ├── token-efficiency/     # [Recommended] Context-compression discipline
│       └── verification-before-completion/ # [Core] Evidence before assertions
├── scripts/
│   ├── qa-orchestrator.py        # [Core] 4-phase Zero-Trust orchestrator
│   ├── orchestrator_core.py      # [Core] Pure deterministic primitives
│   ├── audit-tests.mjs           # [Core] TypeScript AST anti-cheat auditor
│   ├── eval-harness.mjs          # [Recommended] Offline self-test for harness integrity
│   ├── orchestrator-memory.mjs   # [Recommended] Closed-loop recurring blockers memory
│   ├── orchestrator-metrics.mjs  # [Recommended] Pass@1 & latency telemetry
│   ├── flake-tracker.mjs         # [Recommended] Flake rate & quarantine tracking
│   ├── gc-hygiene.mjs            # [Recommended] Stale plans/caches/orphans scanner (--fix archives >7d)
│   ├── compact-run.mjs           # [Recommended] Token-efficient test output wrapper
│   ├── pre-tool-guard.mjs        # [Core] Runtime PreToolUse safety & secret guard
│   ├── stop-guard.mjs            # [Core] Runtime Stop AST check on changed files
│   ├── knowledge-cache.mjs       # [Recommended] TTL + SHA-256 ui-atlas / api-atlas cache
│   ├── route-model.mjs           # [Recommended] 5-axis model router
│   ├── verify-plan-closure.mjs   # [Core] Evidence-based plan closure validator
│   ├── harness-doctor.mjs        # [Core] Strict config schema & environment doctor
│   └── security-policy.json      # [Core] Single Source of Truth security patterns
├── shared/
│   ├── api/                      # Typed HttpClient, AuthManager, API controllers, Zod schemas
│   ├── web/                      # Reusable browser session helpers
│   └── helpers/                  # CleanupRegistry, pollUntil, test data factories, env loader
├── tests/
│   ├── api/<feature>/            # *.positive.api.spec.ts + *.negative.api.spec.ts + README.md
│   ├── web/<feature>/            # pages/ (Page Objects) + specs/<feature>/*.spec.ts
│   ├── mobile/<platform>/        # screens/ (Screen Objects) + specs/<feature>/*.spec.ts
│   └── e2e/<feature>/            # Cross-system E2E specs
├── plans/
│   ├── active/                   # Active feature/adoption plans with checkboxes
│   └── done/                     # Completed plans archive
├── .husky/pre-commit             # [Core] Secret scan + format + lint + typecheck + audit:tests
└── .github/workflows/aqa-ci.yml  # [Core] Manual-only (workflow_dispatch) verification workflow
```

---

## 3. Mandatory Engineering Standards

1. **Zero-Trust Orchestration (`task` vs `feat`):**
   - `task ...` → `FULL` mode: Plan (`verify-plan.mjs`) → `qa-orchestrator.py` (Phase 0 Grounding → Phase 1 Author → Phase 2 Deterministic Code Gate → Phase 3 Independent Read-Only `qa-reviewer` with digest guard & Two-Strike circuit breaker).
   - `feat ...` → `LITE` mode: Fast track for small/isolated tweaks + `npm run verify`.
2. **Strict Separation of Concerns:**
   - Specs (`*.spec.ts`) NEVER contain raw UI selectors — all selectors live in Page Objects (`pages/`) or Screen Objects (`screens/`).
   - Feature folders contain ONLY `*.spec.ts` and `README.md` (no helper/factory files mixed beside specs).
   - Separate positive (`*.positive.*.spec.ts`) and negative/boundary (`*.negative.*.spec.ts`) specs.
   - Zero deep relative imports (`../../`) — always use TypeScript path aliases (`@shared/*`, `@tests/*`, `@config/*`).
3. **Anti-Cheat Quality Gates (Mechanically Enforced):**
   - No hard sleeps (`page.waitForTimeout`, `driver.pause`, `browser.pause`).
   - No bare `.toBeLessThan(500)` without exact status assertions.
   - No all-optional Zod schemas without `.refine()`.
   - No raw `fetch()` without `AbortSignal.timeout(...)`.
   - No raw XPath in Web Playwright code.
   - No hardcoded static year boundaries (`2026-01-01`, `2026-12-31`) or secrets/URLs/credentials.
   - `@prod_safe` tests NEVER contain fuzzing/SQLi/XSS/mutation payloads (`@mutating` auto-blocked on `prod`).
4. **3-Axis Tag Taxonomy + Unique Case IDs:**
   - Every test title starts with `[PREFIX-FEATURE-NNN]`.
   - Every test carries: Layer/Product tag + Suite tag (`@smoke` | `@regression`) + Env Safety tag (`@prod_safe` | `@mutating`).
5. **Cleanup & Multi-Environment Portability:**
   - Register all created backend entities in `CleanupRegistry` and clean them up in `afterEach`.
   - Read all URLs, tokens, and accounts from environment config (`dev`, `staging`, `prod`).
6. **Secret Hygiene & Safe CI:**
   - Pre-commit scans staged diff for leaked secrets/tokens/keys.
   - CI triggers manually (`workflow_dispatch`) by default so pipelines never burn credits or hit environments unexpectedly.
