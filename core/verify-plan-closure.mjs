#!/usr/bin/env node
/**
 * AQA Harness Kit — Evidence-Based Plan Closure Validator (`core/verify-plan-closure.mjs`).
 *
 * Prevents closing a plan (`plans/active/*.md` or `plans/done/*.md` marked Done)
 * without a real `evidence.json` on disk confirming:
 *   - `status === "PASSED"` (or `gates === "PASS"` and `review !== "FAIL"`)
 *   - `playwright.flaky === 0` (when Playwright gate was applicable)
 *   - Matching `plan_path` (prevents reusing stale evidence from another plan)
 *
 * Supports `evidence: N/A` escape hatch for doc/infra-only plans.
 *
 * Usage:
 *   node scripts/verify-plan-closure.mjs [--plan <path>] [--all]
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

function isPlanMarkedDone(relPath, content) {
    if (/(?:^|\/)plans\/done\/[^/]+\.md$/i.test(relPath)) {
        return true;
    }
    if (/(?:^|\n)\s*(?:#{1,4}\s*)?(?:\*\*)?status(?:\*\*)?\s*:\s*(?:\*\*)?done(?:\*\*)?\b/i.test(content)) {
        return true;
    }
    const doneCount = (content.match(/^\s*-\s*\[[xX]\]\s+/gm) || []).length;
    const openCount = (content.match(/^\s*-\s*\[\s\]\s+/gm) || []).length;
    return doneCount > 0 && openCount === 0;
}

function getStagedPlanFiles(repoRoot) {
    try {
        const out = execFileSync('git', ['diff', '--cached', '--name-only', '--diff-filter=ACMR'], {
            cwd: repoRoot,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe'],
        });
        return out
            .split(/\r?\n/)
            .map((s) => s.trim())
            .filter((f) => /^(?:plans\/(?:active|done)\/[^/]+\.md)$/.test(f));
    } catch {
        return [];
    }
}

function getAllPlanFiles(repoRoot) {
    const out = [];
    for (const sub of ['plans/active', 'plans/done']) {
        const dir = path.join(repoRoot, sub);
        if (!fs.existsSync(dir)) continue;
        for (const entry of fs.readdirSync(dir)) {
            if (entry.endsWith('.md')) out.push(`${sub}/${entry}`);
        }
    }
    return out;
}

export function validateSinglePlanClosure(relPath, repoRoot = process.cwd()) {
    const fullPlan = path.join(repoRoot, relPath);
    if (!fs.existsSync(fullPlan)) {
        return { ok: true, skipped: true, reason: 'Plan file does not exist on disk.' };
    }

    const content = fs.readFileSync(fullPlan, 'utf8');
    if (!isPlanMarkedDone(relPath, content)) {
        return { ok: true, closed: false };
    }

    // Explicit escape hatch for doc/infra-only plans
    if (/\bevidence\s*:\s*N\/A\b/i.test(content)) {
        return { ok: true, closed: true, escapeHatch: true };
    }

    // Look for explicit evidence.json path in plan text
    const evMatch = content.match(/([A-Za-z0-9_./-]*logs\/orchestrator\/[A-Za-z0-9._-]+\/evidence\.json)/);
    if (!evMatch) {
        return {
            ok: false,
            closed: true,
            error: `${relPath}: Plan is marked Done/completed but references no \`evidence.json\` (or \`evidence: N/A\`).`,
        };
    }

    const evRel = evMatch[1];
    const evAbs = path.join(repoRoot, evRel);
    if (!fs.existsSync(evAbs)) {
        return {
            ok: false,
            closed: true,
            error: `${relPath}: Referenced evidence file \`${evRel}\` does not exist on disk.`,
        };
    }

    let ev;
    try {
        ev = JSON.parse(fs.readFileSync(evAbs, 'utf8'));
    } catch (err) {
        return {
            ok: false,
            closed: true,
            error: `${relPath}: Malformed JSON in \`${evRel}\`: ${err.message}`,
        };
    }

    const gatesPass = ev.gates ? ev.gates === 'PASS' : Array.isArray(ev.gate_failures) && ev.gate_failures.length === 0;
    const reviewPass = ev.review
        ? ev.review === 'PASS' || ev.review === 'SKIPPED'
        : ev.status === 'PASSED' && (!Array.isArray(ev.reviewer_blockers) || ev.reviewer_blockers.length === 0);

    if (ev.status !== 'PASSED' || !gatesPass || !reviewPass) {
        return {
            ok: false,
            closed: true,
            error: `${relPath}: \`${evRel}\` does not show PASSED gates & review (status=${ev.status}, gates=${ev.gates}, review=${ev.review}).`,
        };
    }

    if (ev.playwright && ev.playwright.applicable === true) {
        if (Number(ev.playwright.flaky) !== 0 || Number(ev.playwright.failed) !== 0 || Number(ev.playwright.passed) <= 0) {
            return {
                ok: false,
                closed: true,
                error: `${relPath}: \`${evRel}\` Playwright gate is not clean (passed=${ev.playwright.passed}, failed=${ev.playwright.failed}, flaky=${ev.playwright.flaky}).`,
            };
        }
    }

    if (ev.plan_path) {
        const expectedBase = path.basename(relPath);
        const actualBase = path.basename(String(ev.plan_path));
        if (expectedBase !== actualBase) {
            return {
                ok: false,
                closed: true,
                error: `${relPath}: \`${evRel}\` belongs to a different plan (\`${ev.plan_path}\`).`,
            };
        }
    }

    return { ok: true, closed: true, evidence: evRel };
}

export function verifyPlanClosure({ repoRoot = process.cwd(), plan = '', all = false } = {}) {
    const targets = plan
        ? [plan]
        : all
          ? getAllPlanFiles(repoRoot)
          : getStagedPlanFiles(repoRoot);

    const errors = [];
    const checked = [];
    for (const rel of targets) {
        const res = validateSinglePlanClosure(rel, repoRoot);
        checked.push({ plan: rel, ...res });
        if (!res.ok) {
            errors.push(res.error);
        }
    }

    return { ok: errors.length === 0, checked, errors };
}

function main() {
    const args = process.argv.slice(2);
    const all = args.includes('--all');
    const planIdx = args.indexOf('--plan');
    const plan = planIdx !== -1 && args[planIdx + 1] ? args[planIdx + 1] : '';

    const res = verifyPlanClosure({ repoRoot: process.cwd(), plan, all });
    if (!res.ok) {
        console.error('[verify-plan-closure] BLOCKED — Plan closure evidence check failed:\n');
        for (const e of res.errors) {
            console.error(`  ✖ ${e}`);
        }
        process.exit(1);
    }

    console.log(`[verify-plan-closure] OK — checked ${res.checked.length} plan(s).`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
    main();
}
