# Bootstrap Prompts — AQA Harness Kit

Paste one of the prompts below into your AI agent immediately after running `install.sh` in your target repository.

---

## 1. New AQA Project (Greenfield)

```text
Use the `adopt-aqa-harness` skill to bootstrap this new AQA project from `AQA_BLUEPRINT.md` and `.agents/.kit-incoming/templates/`.
Ask me at most 3 short questions (layers: API / Web / Mobile / E2E, OpenAPI URL if any, package manager), then configure `aqa-harness.config.json`, `AGENTS.md`, `.agents/mcp_config.json`, `package.json` scripts & devDependencies, ESLint, Prettier, tsconfig, Husky pre-commit, manual CI, and verify everything with `npm run verify` and `npm run eval:harness`.
```

*(Українською)*
```text
Використай скіл `adopt-aqa-harness`, щоб розгорнути AQA-інфраструктуру на цьому новому проєкті згідно з `AQA_BLUEPRINT.md` та шаблонами в `.agents/.kit-incoming/templates/`.
Задай мені максимум 3 коротких питання (які шари потрібні: API / Web / Mobile / E2E, URL OpenAPI якщо є, пакетний менеджер), після чого налаштуй `aqa-harness.config.json`, `AGENTS.md`, `.agents/mcp_config.json`, `package.json` (скрипти + devDependencies), ESLint, Prettier, tsconfig, Husky pre-commit, manual CI і перевір усе через `npm run verify` та `npm run eval:harness`.
```

---

## 2. Existing AQA Project (Brownfield — Safe Audit & Plan First)

```text
Use the `adopt-aqa-harness` skill in Brownfield mode.
DO NOT edit existing files yet. Inspect this repository against `AQA_BLUEPRINT.md` and `.agents/.kit-incoming/` (if present), classify every existing skill/agent/rule/MCP/toolchain file into KEEP / MERGE / ADD / CONFLICT, map existing commands into a proposed `aqa-harness.config.json`, and write a phased rollout plan to `plans/active/adopt-aqa-harness.md`. Reply concisely with a link to the plan and wait for my approval.
```

*(Українською)*
```text
Використай скіл `adopt-aqa-harness` у режимі Brownfield.
Нічого з існуючих файлів поки НЕ змінюй. Проаналізуй цей репозиторій відносно `AQA_BLUEPRINT.md` та `.agents/.kit-incoming/`, розклади всі наявні скіли/агенти/правила/MCP/лінтери по категоріях KEEP / MERGE / ADD / CONFLICT, замап існуючі команди в проєкт `aqa-harness.config.json` і збережи покроковий план у `plans/active/adopt-aqa-harness.md`. У чаті дай коротке резюме з посиланням на план і чекай мого підтвердження.
```

---

## 3. Daily Usage After Setup

- **Full Zero-Trust Pipeline (new feature / complex tests):**
  `task Add API + Web tests for Checkout flow (see ticket URL)`
- **Fast Track (small isolated tweak):**
  `feat Fix selector in LoginPage for submit button`
