# AQA Automation Standards

These rules govern all test automation code in this repository across API, Web (Playwright), Mobile (Appium/WDIO), and E2E layers.

## 1. Architecture & Boundaries
- All tests live under `tests/` separated by layer (`tests/api/`, `tests/web/`, `tests/mobile/`, `tests/e2e/`).
- Feature spec folders contain **ONLY `*.spec.ts` files and `README.md`** — NEVER place helpers, fixtures, factories, or Page/Screen Objects alongside specs.
- Reusable infrastructure belongs in `shared/` (`shared/api/`, `shared/web/`, `shared/helpers/`).
- **Separate Positive & Negative Specs:** Keep positive (`*.positive.*.spec.ts`) and negative/boundary (`*.negative.*.spec.ts`) scenarios in separate files.
- **Zero Deep Relative Imports (`../../`):** Always use TypeScript path aliases (`@shared/*`, `@tests/*`, `@config/*`).
- **Zero Raw Selectors in Specs:** All UI selectors live strictly inside Page Objects (`pages/`) or Screen Objects (`screens/`).
- **Multi-Environment Portability:** Never hardcode URLs, tokens, accounts, or credentials — always read from environment config (`dev`, `staging`, `prod`).

## 2. Test Case IDs & 3-Axis Tag Taxonomy
Every `test(...)` / `it(...)` title MUST start with a unique ID `[PREFIX-FEATURE-NNN]` and carry tags from all 3 axes:
- **Layer / Product:** e.g. `@api`, `@web`, `@mobile`, `@e2e` (configured in `aqa-harness.config.json`)
- **Suite Level:** `@smoke` or `@regression`
- **Env Safety:** `@prod_safe` (read-only) or `@mutating` (creates/modifies/deletes data or fuzzes; blocked on `prod`)

## 3. Locator Priority
- **Web (Playwright):** `getByRole` / `getByLabel` / `getByTestId` / `getByText` → scoped CSS `.filter({ has: ... })`. **NEVER use XPath.**
- **Mobile (iOS/Android):** Accessibility ID (`~id`) → native Predicate/ClassChain (iOS) / UiSelector (Android). **NEVER use XPath** unless no native locator exists.

## 4. Synchronization & Cleanup
- **NEVER use hard sleeps** (`page.waitForTimeout`, `driver.pause`, `browser.pause`). Use explicit UI waits, web-first assertions, and `pollUntil()`.
- Register all created backend entities in `CleanupRegistry` and clean them up in `afterEach`.
- Mask secrets and tokens in all logs and test attachments.

## 5. Quality Gates
- Strict TypeScript (no `any`). Every commit MUST pass `npm run verify` (`format`, `lint`, `typecheck`, `audit:tests`).
- Never commit `.env*`, `logs/`, `dumps/`, `allure-results/`, `test-results/`, or `playwright-report/`.
