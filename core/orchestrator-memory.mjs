#!/usr/bin/env node
/**
 * AQA Harness Closed-Loop Memory Synthesizer (`npm run memory:brief`).
 *
 * Closes the feedback loop between historical orchestrator runs (`logs/orchestrator-runs.jsonl`)
 * and flake history (`logs/flake-history.json`), persisting `logs/orchestrator-memory.json`
 * and emitting a compact, token-efficient prompt brief for Phase 0 Grounding & Phase 1 Author.
 *
 * Usage:
 *   node scripts/orchestrator-memory.mjs [--brief] [--json] [--ledger=...] [--flakes=...] [--out=...]
 */

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const repoRoot = process.cwd();
const argv = process.argv.slice(2);

let ledgerPath = path.join(repoRoot, 'logs/orchestrator-runs.jsonl');
let flakePath = path.join(repoRoot, 'logs/flake-history.json');
let outPath = path.join(repoRoot, 'logs/orchestrator-memory.json');
let mode = 'sync';

for (const arg of argv) {
    if (arg === '--brief') {
        mode = 'brief';
    } else if (arg === '--json') {
        mode = 'json';
    } else if (arg === '--help' || arg === '-h') {
        console.log(
            'Usage: node scripts/orchestrator-memory.mjs [--brief|--json] [--ledger=...] [--flakes=...] [--out=...]'
        );
        process.exit(0);
    } else if (arg.startsWith('--ledger=')) {
        ledgerPath = path.resolve(repoRoot, arg.slice('--ledger='.length));
    } else if (arg.startsWith('--flakes=')) {
        flakePath = path.resolve(repoRoot, arg.slice('--flakes='.length));
    } else if (arg.startsWith('--out=')) {
        outPath = path.resolve(repoRoot, arg.slice('--out='.length));
    } else {
        console.error(`[orchestrator-memory] Unknown argument "${arg}".`);
        process.exit(1);
    }
}

function readJsonl(filePath) {
    if (!fs.existsSync(filePath)) return [];
    return fs
        .readFileSync(filePath, 'utf8')
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => {
            try {
                return JSON.parse(l);
            } catch {
                return null;
            }
        })
        .filter(Boolean);
}

function extractFlakyTests(filePath) {
    if (!fs.existsSync(filePath)) return [];
    try {
        const data = JSON.parse(fs.readFileSync(filePath, 'utf8'));
        const tests = data && typeof data.tests === 'object' ? data.tests : {};
        const flagged = [];
        for (const [id, entry] of Object.entries(tests)) {
            const runs = Array.isArray(entry?.runs) ? entry.runs : [];
            if (runs.length < 2) continue;
            const badCount = runs.filter((h) => h.outcome === 'flaky' || h.outcome === 'failed').length;
            const flakeRate = Number(((badCount / runs.length) * 100).toFixed(1));
            if (flakeRate >= 20) {
                flagged.push({
                    id,
                    flakeRatePct: flakeRate,
                    runs: runs.length,
                    quarantined: runs.length >= 3 && flakeRate >= 40,
                    lastSeen: runs[runs.length - 1]?.ts || null,
                });
            }
        }
        return flagged.sort((a, b) => b.flakeRatePct - a.flakeRatePct).slice(0, 10);
    } catch {
        return [];
    }
}

const runs = readJsonl(ledgerPath).slice(-100);
const blockerByCode = new Map();
const gateFreq = new Map();

function parseBlocker(raw) {
    if (raw && typeof raw === 'object') {
        const code = String(raw.code || 'OTHER').trim().toUpperCase() || 'OTHER';
        const file = String(raw.file || '(general)').trim() || '(general)';
        const reason = String(raw.reason || '').replace(/\s+/g, ' ').trim().slice(0, 140);
        return { code, label: `${file}: ${reason || '(no reason)'}` };
    }
    const text = String(raw || '').replace(/\s+/g, ' ').trim();
    const m = text.match(/^\[([A-Z_]+)\]\s*(.*)$/);
    if (m) {
        return { code: m[1], label: m[2].slice(0, 140) };
    }
    return { code: 'OTHER', label: text.slice(0, 140) };
}

for (const run of runs) {
    for (const b of Array.isArray(run.reviewer_blockers) ? run.reviewer_blockers : []) {
        const parsed = parseBlocker(b);
        if (!parsed.label) continue;
        const entry = blockerByCode.get(parsed.code) || { code: parsed.code, count: 0, examples: [] };
        entry.count += 1;
        if (entry.examples.length < 2 && !entry.examples.includes(parsed.label)) {
            entry.examples.push(parsed.label);
        }
        blockerByCode.set(parsed.code, entry);
    }
    for (const g of Array.isArray(run.gate_failures) ? run.gate_failures : []) {
        const clean = String(g).replace(/\s+/g, ' ').trim().slice(0, 140);
        if (clean) gateFreq.set(clean, (gateFreq.get(clean) || 0) + 1);
    }
}

const recurringBlockers = [...blockerByCode.values()]
    .sort((a, b) => b.count - a.count)
    .slice(0, 6)
    .map(({ code, count, examples }) => ({
        code,
        count,
        pattern: `[${code}] ${examples[0] || ''}`.trim(),
        examples,
    }));

const recurringGateFailures = [...gateFreq.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([pattern, count]) => ({ pattern, count }));

const flakyTests = extractFlakyTests(flakePath);

const memory = {
    schemaVersion: 1,
    updatedAt: new Date().toISOString(),
    analyzedRuns: runs.length,
    recurringBlockers,
    recurringGateFailures,
    flakyTests,
};

fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, JSON.stringify(memory, null, 2) + '\n', 'utf8');

if (mode === 'json') {
    console.log(JSON.stringify(memory, null, 2));
} else if (mode === 'brief') {
    const lines = ['=== CLOSED-LOOP MEMORY & FLAKE QUARANTINE BRIEF ==='];
    if (recurringBlockers.length === 0 && recurringGateFailures.length === 0 && flakyTests.length === 0) {
        lines.push('- No recurring orchestrator blockers or active flaky quarantines recorded yet.');
    } else {
        if (recurringBlockers.length > 0) {
            lines.push('Recurring Reviewer Blockers (PROACTIVELY PREVENT):');
            for (const b of recurringBlockers) lines.push(`  - (${b.count}x) ${b.pattern}`);
        }
        if (recurringGateFailures.length > 0) {
            lines.push('Recurring Code Gate Failures:');
            for (const g of recurringGateFailures) lines.push(`  - (${g.count}x) ${g.pattern}`);
        }
        if (flakyTests.length > 0) {
            lines.push('Active Flaky / Quarantined Tests:');
            for (const f of flakyTests) {
                const badge = f.quarantined ? 'QUARANTINE' : 'WATCH';
                lines.push(`  - [${badge}] ${f.id} (${f.flakeRatePct}% non-pass over ${f.runs} runs)`);
            }
        }
    }
    console.log(lines.join('\n'));
} else {
    console.log(
        `[orchestrator-memory] Synced ${path.relative(repoRoot, outPath)} (runs=${runs.length}, blockers=${recurringBlockers.length}, flaky=${flakyTests.length}).`
    );
}
