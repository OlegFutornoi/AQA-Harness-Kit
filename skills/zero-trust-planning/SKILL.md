---
name: zero-trust-planning
description: Evidence-first, scale-adaptive pre-plan grounding, adversarial interrogation, and mechanical plan verification before writing code.
---

# Zero-Trust Planning

Use before writing code on any `task` (FULL mode) or multi-file feature request.

## Mode Selection
- **`task ...` prefix** → **FULL** plan (mandatory grounding + acceptance criteria matrix + `verify-plan.mjs`).
- **`feat ...` prefix** → **LITE** plan (concise checklist or direct edit + `npm run verify`).

## Workflow
1. **Evidence Grounding (Read-Only):**
   - Inspect real files, OpenAPI specs, existing Page/Screen Objects, and `aqa-harness.config.json`.
   - Verify library APIs via `context7` MCP — never rely on memory.
   - Never invent endpoint paths, status codes, or field names.
2. **Write Concise Plan in `plans/active/<YYYY-MM-DD>-<slug>.md`:**
   - Include `> **Source of Truth:**` (issue/ticket URL if applicable).
   - Include verified facts, target file paths, positive & negative test matrix, and ordered `- [ ]` checkboxes.
3. **Mechanical Verification:**
   - Run `node .agents/skills/zero-trust-planning/scripts/verify-plan.mjs plans/active/<file>.md`.
   - Fix any missing sections, ungrounded paths, or ambiguity before handing off to Stage 2.
4. **Chat Brevity:**
   - Put all tables and checklists inside the plan file; reply in chat in 1–2 sentences with a clickable link to the plan.
