#!/usr/bin/env node
/**
 * AQA Harness Flake-Rate Tracker & Quarantine Report (`npm run flakes:record` / `npm run report:flakes`).
 *
 * Ingests test outcomes from `allure-results/*-result.json` (Playwright + WDIO iOS)
 * or `test-results/report.json` (when PW_JSON_REPORT=1), maintains a rolling 30-run history
 * per `[TEST-ID]` in `logs/flake-history.json`, and prints a Flake / Quarantine report.
 *
 * Usage:
 *   node scripts/flake-tracker.mjs record [--source=auto|allure|playwright]
 *   node scripts/flake-tracker.mjs report [--min-runs=2] [--top=20]
 */

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const repoRoot = process.cwd();
const historyPath = path.join(repoRoot, 'logs/flake-history.json');
const allureDir = path.join(repoRoot, 'allure-results');
const pwReportPath = path.join(repoRoot, 'test-results/report.json');
const MAX_HISTORY_PER_TEST = 30;

const command = process.argv[2] || 'report';
const sourceArg = (process.argv.find((a) => a.startsWith('--source=')) || '--source=auto').split('=')[1];
const minRuns = Number((process.argv.find((a) => a.startsWith('--min-runs=')) || '--min-runs=1').split('=')[1]) || 1;
const topN = Number((process.argv.find((a) => a.startsWith('--top=')) || '--top=20').split('=')[1]) || 20;

const TEST_ID_REGEX = /\[([A-Z0-9]{2,8}-[A-Z0-9]+-\d{3,4})\]/;

function extractId(title) {
    const match = String(title || '').match(TEST_ID_REGEX);
    return match ? match[1] : String(title || 'UNKNOWN').slice(0, 60);
}

function loadHistory() {
    if (!fs.existsSync(historyPath)) {
        return { schemaVersion: 1, updatedAt: null, tests: {} };
    }
    try {
        return JSON.parse(fs.readFileSync(historyPath, 'utf8'));
    } catch {
        return { schemaVersion: 1, updatedAt: null, tests: {} };
    }
}

function saveHistory(data) {
    fs.mkdirSync(path.dirname(historyPath), { recursive: true });
    data.updatedAt = new Date().toISOString();
    fs.writeFileSync(historyPath, JSON.stringify(data, null, 2) + '\n', 'utf8');
}

function readAllureOutcomes() {
    if (!fs.existsSync(allureDir)) return [];
    const files = fs.readdirSync(allureDir).filter((f) => f.endsWith('-result.json'));
    const byId = new Map();

    for (const file of files) {
        try {
            const raw = JSON.parse(fs.readFileSync(path.join(allureDir, file), 'utf8'));
            const status = raw.status || 'unknown';
            if (status === 'skipped') continue;
            const id = extractId(raw.name || raw.fullName);
            const passed = status === 'passed';
            const durationMs =
                typeof raw.stop === 'number' && typeof raw.start === 'number' ? Math.max(0, raw.stop - raw.start) : 0;

            const prev = byId.get(id);
            if (!prev) {
                byId.set(id, { id, title: raw.name || id, attempts: 1, passed, hadFailure: !passed, durationMs });
            } else {
                prev.attempts += 1;
                prev.passed = prev.passed || passed;
                prev.hadFailure = prev.hadFailure || !passed;
                prev.durationMs += durationMs;
            }
        } catch (err) {
            console.warn(`[flake-tracker] Skipping malformed ${file}: ${err.message}`);
        }
    }

    return [...byId.values()].map((item) => ({
        id: item.id,
        title: item.title,
        outcome: item.passed && item.hadFailure ? 'flaky' : item.passed ? 'passed' : 'failed',
        durationMs: item.durationMs,
        ts: new Date().toISOString(),
    }));
}

function readPlaywrightOutcomes() {
    if (!fs.existsSync(pwReportPath)) return [];
    const report = JSON.parse(fs.readFileSync(pwReportPath, 'utf8'));
    const outcomes = [];

    const walk = (suite) => {
        for (const spec of suite.specs ?? []) {
            for (const t of spec.tests ?? []) {
                const results = t.results ?? [];
                if (results.length === 0) continue;
                const statuses = results.map((r) => r.status);
                if (statuses.every((s) => s === 'skipped')) continue;

                const anyPass = statuses.includes('passed');
                const anyFail = statuses.some((s) => s === 'failed' || s === 'timedOut' || s === 'interrupted');
                const outcome = anyPass && anyFail ? 'flaky' : anyPass ? 'passed' : 'failed';
                const durationMs = results.reduce((acc, r) => acc + (r.duration || 0), 0);

                outcomes.push({
                    id: extractId(spec.title),
                    title: spec.title,
                    outcome,
                    durationMs,
                    ts: new Date().toISOString(),
                });
            }
        }
        for (const child of suite.suites ?? []) walk(child);
    };

    for (const rootSuite of report.suites ?? []) walk(rootSuite);
    return outcomes;
}

function recordRun() {
    let outcomes;
    let usedSource = sourceArg;

    if (sourceArg === 'allure') {
        outcomes = readAllureOutcomes();
    } else if (sourceArg === 'playwright') {
        outcomes = readPlaywrightOutcomes();
    } else {
        outcomes = readAllureOutcomes();
        usedSource = 'allure-results';
        if (outcomes.length === 0) {
            outcomes = readPlaywrightOutcomes();
            usedSource = 'test-results/report.json';
        }
    }

    if (outcomes.length === 0) {
        console.log('No test results found in allure-results/ or test-results/report.json. Nothing recorded.');
        process.exit(0);
    }

    const history = loadHistory();
    for (const item of outcomes) {
        const entry = history.tests[item.id] || { title: item.title, runs: [] };
        entry.title = item.title;
        entry.runs.push({ outcome: item.outcome, durationMs: item.durationMs, ts: item.ts });
        if (entry.runs.length > MAX_HISTORY_PER_TEST) {
            entry.runs = entry.runs.slice(-MAX_HISTORY_PER_TEST);
        }
        history.tests[item.id] = entry;
    }

    saveHistory(history);
    const flakyNow = outcomes.filter((o) => o.outcome === 'flaky').length;
    const failedNow = outcomes.filter((o) => o.outcome === 'failed').length;
    console.log(
        `Recorded ${outcomes.length} test outcome(s) from ${usedSource} -> logs/flake-history.json (failed: ${failedNow}, retried-flaky: ${flakyNow}).`
    );
}

function printReport() {
    const history = loadHistory();
    const entries = Object.entries(history.tests || {});

    if (entries.length === 0) {
        console.log('No flake history yet. Run tests, then run `npm run flakes:record`.');
        process.exit(0);
    }

    const rows = [];
    for (const [id, data] of entries) {
        const runs = data.runs || [];
        if (runs.length < minRuns) continue;

        const passed = runs.filter((r) => r.outcome === 'passed').length;
        const flaky = runs.filter((r) => r.outcome === 'flaky').length;
        const failed = runs.filter((r) => r.outcome === 'failed').length;
        const unstableCount = flaky + failed;
        const unstableRate = Math.round((unstableCount / runs.length) * 100);
        const avgSec = (runs.reduce((a, r) => a + (r.durationMs || 0), 0) / runs.length / 1000).toFixed(1);

        let status = 'STABLE';
        if (unstableRate >= 40 && runs.length >= 3) {
            status = 'QUARANTINE';
        } else if (unstableCount > 0) {
            status = 'FLAKY';
        }

        rows.push({ id, runs: runs.length, passed, flaky, failed, unstableRate, avgSec, status });
    }

    rows.sort((a, b) => b.unstableRate - a.unstableRate || b.failed - a.failed || b.runs - a.runs);

    console.log(
        `\nAQA Harness Flake-Rate Report (rolling last ${MAX_HISTORY_PER_TEST} runs | updated: ${history.updatedAt || 'n/a'})`
    );
    console.log('─'.repeat(86));
    console.log(
        `${'TEST ID'.padEnd(26)} ${'RUNS'.padStart(5)} ${'PASS'.padStart(5)} ${'FAIL'.padStart(5)} ${'RETRY'.padStart(6)} ${'UNSTABLE'.padStart(9)} ${'AVG'.padStart(6)}  STATUS`
    );
    console.log('─'.repeat(86));

    for (const r of rows.slice(0, topN)) {
        console.log(
            `${r.id.padEnd(26)} ${String(r.runs).padStart(5)} ${String(r.passed).padStart(5)} ${String(r.failed).padStart(5)} ${String(r.flaky).padStart(6)} ${(r.unstableRate + '%').padStart(9)} ${(r.avgSec + 's').padStart(6)}  ${r.status}`
        );
    }

    const quarantineCount = rows.filter((r) => r.status === 'QUARANTINE').length;
    const flakyCount = rows.filter((r) => r.status === 'FLAKY').length;
    console.log('─'.repeat(86));
    console.log(`Total tracked: ${rows.length} | QUARANTINE (>=40%): ${quarantineCount} | FLAKY: ${flakyCount}`);
}

if (command === 'record') {
    recordRun();
} else if (command === 'report') {
    printReport();
} else {
    console.error(
        'Usage: node scripts/flake-tracker.mjs <record|report> [--source=auto|allure|playwright] [--min-runs=1] [--top=20]'
    );
    process.exit(1);
}
