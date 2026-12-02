# Zero-Trust AQA Coding Guardrails

Mechanically enforced by `scripts/audit-tests.mjs` and verified adversarially by `qa-reviewer`.

1. **No Weakened Status Assertions (`NO_BARE_LT_500`):** Never assert bare `expect(status).toBeLessThan(500)` without an exact status check (`toBe(400)`, `toContain(status)`). Negative validation tests must never accept `200 OK`.
2. **No All-Optional Schemas (`NO_ALL_OPTIONAL_ZOD`):** Every Zod `z.object()` / `z.looseObject()` contract MUST have at least one required field or `.refine()` so empty `{}` cannot pass silently.
3. **No Vacuous Loops:** Before iterating over rows/items to assert values, ALWAYS assert `expect(rows.length).toBeGreaterThan(0)` and ensure conditional checks cannot silently skip every row.
4. **No Hard Sleeps (`NO_HARD_SLEEP`):** `page.waitForTimeout()`, `driver.pause()`, and `browser.pause()` are strictly forbidden.
5. **No Raw Locators or XPath in Web (`NO_RAW_LOCATORS_IN_WEB_SPEC`, `NO_XPATH_IN_WEB`):** Specs only call Page Object methods; Page Objects use semantic Playwright locators scoped to containers (`NO_UNSCOPED_TABLE_ROWS_IN_WEB`).
6. **No Raw `fetch()` Without Timeout (`NO_RAW_FETCH_WITHOUT_TIMEOUT`):** Any `fetch()` outside `HttpClient` MUST pass `signal: AbortSignal.timeout(30_000)`.
7. **No `@prod_safe` Fuzzing (`NO_PROD_SAFE_FUZZ`):** Tests with SQLi, XSS, path-traversal, or fuzz payloads MUST be tagged `@mutating`.
8. **No Hardcoded Year Boundaries (`NO_HARDCODED_YEAR_DATES`):** Never hardcode `'2025-01-01'` or `'2026-12-31'` in specs — compute date windows dynamically relative to today.
9. **No Silent UI→API Fallbacks:** If a UI test fails to click/interact with an element, fail loudly — never silently fall back to an API call.
10. **Mobile WDA Safety (`NO_BARE_IS_EXISTING`, `NO_PROMISE_ALL_WDA`):** Never call `Promise.all()` on single-threaded WDA commands and prefer explicit `isDisplayed(timeout)` over bare `.isExisting()`.
