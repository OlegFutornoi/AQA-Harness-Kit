---
name: adopt-aqa-harness
description: Inspect a new (Greenfield) or existing (Brownfield) AQA repository against AQA_BLUEPRINT.md, perform a non-destructive 3-way gap & conflict analysis for existing skills/agents/rules/MCP/toolchain, generate a phased rollout plan in plans/active/adopt-aqa-harness.md, and execute adoption after user approval.
---

# Adopt AQA Harness (Greenfield & Brownfield Skill)

Use this skill whenever the user installs `aqa-harness-kit` into a **brand-new** or **existing** AQA repository, or asks to audit/upgrade an existing repository's QA harness.

---

## Core Safety Contract (Non-Destructive by Default)

1. **NEVER silently overwrite** existing user files (`AGENTS.md`, `.agents/skills/*`, `.agents/agents/*`, `.agents/rules/*`, `.agents/mcp_config.json`, `eslint.config.*`, `.prettierrc*`, `.husky/pre-commit`, `package.json`, CI workflows).
2. **Always inspect `.agents/.kit-incoming/`** if present — `install.sh` places reference kit files there whenever a target file already existed.
3. **Brownfield = Plan First, Edit Second:** On any existing repository, ALWAYS produce `plans/active/adopt-aqa-harness.md` and wait for explicit user approval before modifying existing files.

---

## Phase 1: Mode Detection & Read-Only Discovery

Inspect the repository root **without editing any files**:

1. **Detect Mode:**
   - **Greenfield:** No `tests/` (or empty), no `package.json` (or fresh `npm init`), no existing `.agents/agents/` or `.agents/rules/`.
   - **Brownfield:** Existing test files, `package.json` / `pyproject.toml`, existing linters/CI, or existing `.agents/` customizations.
2. **Inventory Existing Assets (Read-Only):**
   - Language & test runner (`package.json`, `playwright.config.*`, `wdio.conf.*`, `vitest.config.*`, `jest.config.*`, `pyproject.toml`).
   - Existing folder structure (`tests/`, `src/`, `shared/`, `pages/`, `screens/`, `helpers/`).
   - Existing toolchain (`eslint*`, `.prettier*`, `tsconfig.json`, `.husky/`, `.github/workflows/`).
   - Existing AI/Agent setup (`AGENTS.md`, `.agents/skills/*`, `.agents/agents/*`, `.agents/rules/*`, `.agents/mcp_config.json`).
   - Any `.agents/.kit-incoming/` files left by `install.sh`.
3. **Compare Against `AQA_BLUEPRINT.md`:**
   - Check every **Core**, **Recommended**, and **Optional** item.

---

## Phase 2A: Greenfield Flow (New AQA Project)

1. Ask the user **at most 3–4 short questions** (skip any already answered in their prompt):
   - Which test layers are needed? (`api`, `web` Playwright, `mobile` Appium/WDIO, `e2e`)
   - Project name & OpenAPI/Swagger spec URL (if API layer is enabled)?
   - Package manager (`npm` / `pnpm`)?
2. Scaffold the complete AQA construction from `templates/` (or `.agents/.kit-incoming/`):
   - Generate `aqa-harness.config.json` tailored to selected layers.
   - Generate `AGENTS.md` (with `task`/`feat` routing and active author agents).
   - Copy `.agents/rules/aqa-standards.md`, `.agents/rules/coding-guardrails.md`, selected `.agents/agents/*.md`, and `.agents/mcp_config.json`.
   - Initialize `package.json` with scripts from `templates/toolchain/package.scripts.json` and install required packages from `templates/toolchain/dev-dependencies.json` matching the selected layers.
   - Copy `eslint.config.mjs`, `.prettierrc`, `.prettierignore`, `tsconfig.json` (with `@shared/*`, `@tests/*`, `@config/*`), `.husky/pre-commit`, and `.github/workflows/aqa-ci.yml`.
   - Create starter folder skeleton (`tests/{api,web,mobile,e2e}/`, `shared/{api,helpers}/`, `plans/{active,done}/`, `.env.example`).
3. Run verification:
   - `npm run verify`
   - `npm run eval:harness`
4. Remove `.agents/.kit-incoming/` once cleanly applied and report concise summary.

---

## Phase 2B: Brownfield Flow (Existing AQA Project)

1. **Classify EVERY existing agent/skill/rule/config item into 4 buckets:**
   - **KEEP:** Unique project-specific skills, agents, or domain helpers (do NOT touch; register existing custom author agents in `aqa-harness.config.json` -> `authors.valid` and `AGENTS.md`).
   - **MERGE:** Overlapping files (`AGENTS.md`, `.agents/mcp_config.json`, `eslint.config.*`, `.husky/pre-commit`, `package.json`, existing `qa-reviewer` or `git-commit` skill) — list the exact missing gates/MCP servers/scripts to add without losing user customizations.
   - **ADD:** Missing Core/Recommended components (`aqa-harness.config.json`, `scripts/audit-tests.mjs`, `scripts/qa-orchestrator.py`, `zero-trust-planning`, `zero-trust-review`, etc.).
   - **CONFLICT:** Any existing convention that directly contradicts `AQA_BLUEPRINT.md` (e.g., different folder layout, legacy `../../` imports, existing CI auto-triggers) — present explicit options and ask the user to decide.
2. **Map Existing Commands into `aqa-harness.config.json`:**
   - Preserve the project's existing `lint`, `typecheck`, and test commands so legacy tests keep running immediately.
   - If existing code has legacy violations for `audit:tests`, recommend a phased rollout (e.g., run `audit:tests` on newly changed files first, or create a separate cleanup task).
3. **Write `plans/active/adopt-aqa-harness.md`:**
   - Include: Discovered Stack, Gap Analysis Table (Blueprint vs Repo), 4-Bucket Asset Classification (`KEEP` / `MERGE` / `ADD` / `CONFLICT`), Proposed `aqa-harness.config.json`, and ordered checkboxes `- [ ]`.
   - Follow **Strict Chat Brevity**: reply in 1–2 concise sentences with a clickable link to `plans/active/adopt-aqa-harness.md` and ask for approval (plus any `CONFLICT` decisions).
4. **Execute After User Approval:**
   - Apply `ADD` and approved `MERGE` items step by step, marking `[x]` in the plan.
   - Clean up `.agents/.kit-incoming/` after all merges are resolved.
   - Verify with `npm run verify` and `npm run eval:harness` (plus existing project smoke test if safe).
   - Move completed plan to `plans/done/`.
