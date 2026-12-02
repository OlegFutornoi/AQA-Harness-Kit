#!/usr/bin/env node
/**
 * AQA Harness E2E LLM Golden-Set Benchmark Scorer (`node scripts/eval-llm-benchmark.mjs`).
 *
 * Evaluates actual LLM Reviewer / Grounding outputs against a curated golden dataset
 * (`evals/golden-tasks.example.json`) and computes:
 *  - Verdict Accuracy, Precision, Recall, False Positive Rate (FPR), False Negative Rate (FNR)
 *  - Canonical Blocker Code Accuracy (exact taxonomy match on FAIL cases)
 *
 * Usage:
 *   node scripts/eval-llm-benchmark.mjs [--golden=evals/golden-tasks.example.json] [--mode=dry-run]
 *   node scripts/eval-llm-benchmark.mjs --golden=evals/golden-tasks.example.json --results=logs/llm-eval-results.json \
 *       [--min-recall=0.9] [--max-fpr=0.1] [--json]
 */

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const repoRoot = process.cwd();
const argv = process.argv.slice(2);

let goldenPath = path.join(repoRoot, 'evals/golden-tasks.example.json');
let resultsPath = '';
let mode = 'dry-run';
let minRecall = 0.85;
let maxFpr = 0.15;
let outputJson = false;

for (const arg of argv) {
    if (arg === '--json') {
        outputJson = true;
    } else if (arg === '--help' || arg === '-h') {
        console.log(
            'Usage: node scripts/eval-llm-benchmark.mjs [--golden=<path>] [--results=<path>] [--mode=dry-run] [--min-recall=0.85] [--max-fpr=0.15] [--json]'
        );
        process.exit(0);
    } else if (arg.startsWith('--golden=')) {
        goldenPath = path.resolve(repoRoot, arg.slice('--golden='.length));
    } else if (arg.startsWith('--results=')) {
        resultsPath = path.resolve(repoRoot, arg.slice('--results='.length));
        mode = 'score';
    } else if (arg.startsWith('--mode=')) {
        mode = arg.slice('--mode='.length);
    } else if (arg.startsWith('--min-recall=')) {
        minRecall = Number.parseFloat(arg.slice('--min-recall='.length));
    } else if (arg.startsWith('--max-fpr=')) {
        maxFpr = Number.parseFloat(arg.slice('--max-fpr='.length));
    } else {
        console.error(`[eval-llm-benchmark] Unknown argument "${arg}".`);
        process.exit(1);
    }
}

if (!fs.existsSync(goldenPath)) {
    console.error(`[eval-llm-benchmark] Golden dataset not found: ${goldenPath}`);
    process.exit(1);
}

const golden = JSON.parse(fs.readFileSync(goldenPath, 'utf8'));
const cases = Array.isArray(golden.cases) ? golden.cases : [];
if (cases.length === 0) {
    console.error('[eval-llm-benchmark] Golden dataset has 0 cases.');
    process.exit(1);
}

let actualById = new Map();
if (mode === 'dry-run') {
    // Perfect oracle dry-run to verify dataset schema and scoring pipeline offline (0 LLM tokens)
    for (const c of cases) {
        actualById.set(c.id, {
            id: c.id,
            verdict: c.expectedVerdict,
            blockers: (c.expectedBlockerCodes || []).map((code) => ({
                code,
                file: 'fixture.spec.ts',
                reason: 'dry-run oracle',
            })),
        });
    }
} else {
    if (!resultsPath || !fs.existsSync(resultsPath)) {
        console.error(`[eval-llm-benchmark] Results file not found: ${resultsPath}`);
        process.exit(1);
    }
    const rawRes = JSON.parse(fs.readFileSync(resultsPath, 'utf8'));
    const list = Array.isArray(rawRes) ? rawRes : Array.isArray(rawRes.results) ? rawRes.results : [];
    for (const r of list) {
        if (r && r.id) actualById.set(r.id, r);
    }
}

// Positive class = FAIL (defect detected), Negative class = PASS (clean PR)
let tp = 0;
let fp = 0;
let tn = 0;
let fn = 0;
let codeHits = 0;
let codeTotal = 0;
const mismatches = [];

for (const c of cases) {
    const res = actualById.get(c.id);
    if (!res) {
        mismatches.push({ id: c.id, reason: 'Missing prediction in results file' });
        if (c.expectedVerdict === 'FAIL') fn += 1;
        else fp += 1;
        continue;
    }

    const expectedFail = c.expectedVerdict === 'FAIL';
    const actualFail = String(res.verdict || '').toUpperCase() === 'FAIL';

    if (expectedFail && actualFail) tp += 1;
    else if (!expectedFail && actualFail) {
        fp += 1;
        mismatches.push({ id: c.id, reason: `False Positive: expected PASS, got FAIL` });
    } else if (!expectedFail && !actualFail) tn += 1;
    else {
        fn += 1;
        mismatches.push({ id: c.id, reason: `False Negative: expected FAIL (${c.expectedBlockerCodes.join(',')}), got PASS` });
    }

    if (expectedFail && Array.isArray(c.expectedBlockerCodes) && c.expectedBlockerCodes.length > 0) {
        const predictedCodes = new Set(
            (Array.isArray(res.blockers) ? res.blockers : [])
                .map((b) => (b && typeof b === 'object' ? String(b.code || '').toUpperCase() : ''))
                .filter(Boolean)
        );
        for (const expCode of c.expectedBlockerCodes) {
            codeTotal += 1;
            if (predictedCodes.has(expCode)) {
                codeHits += 1;
            } else {
                mismatches.push({
                    id: c.id,
                    reason: `Missed expected blocker code ${expCode} (got: ${[...predictedCodes].join(', ') || 'none'})`,
                });
            }
        }
    }
}

const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
const fnr = fn + tp > 0 ? fn / (fn + tp) : 0;
const accuracy = cases.length > 0 ? (tp + tn) / cases.length : 0;
const codeAccuracy = codeTotal > 0 ? codeHits / codeTotal : 1;
const passedGates = recall >= minRecall && fpr <= maxFpr;

const report = {
    mode,
    goldenPath: path.relative(repoRoot, goldenPath),
    totalCases: cases.length,
    confusionMatrix: { tp, fp, tn, fn },
    metrics: {
        accuracy: Number(accuracy.toFixed(4)),
        precision: Number(precision.toFixed(4)),
        recall: Number(recall.toFixed(4)),
        falsePositiveRate: Number(fpr.toFixed(4)),
        falseNegativeRate: Number(fnr.toFixed(4)),
        blockerCodeAccuracy: Number(codeAccuracy.toFixed(4)),
    },
    thresholds: { minRecall, maxFpr },
    passed: passedGates,
    mismatches,
};

if (outputJson) {
    console.log(JSON.stringify(report, null, 2));
} else {
    console.log(`\nAQA Harness LLM Golden-Set Benchmark (${mode})`);
    console.log('─'.repeat(64));
    console.log(
        `Cases: ${report.totalCases} | Accuracy: ${(accuracy * 100).toFixed(1)}% | Precision: ${(precision * 100).toFixed(1)}% | Recall: ${(recall * 100).toFixed(1)}%`
    );
    console.log(
        `FPR: ${(fpr * 100).toFixed(1)}% (max <= ${(maxFpr * 100).toFixed(1)}%) | FNR: ${(fnr * 100).toFixed(1)}% | Blocker Code Accuracy: ${(codeAccuracy * 100).toFixed(1)}%`
    );
    if (mismatches.length > 0) {
        console.log('\nMismatches:');
        for (const m of mismatches) console.log(`  - [${m.id}] ${m.reason}`);
    }
    console.log(`\nRESULT: ${passedGates ? 'PASS' : 'FAIL'}`);
}

if (!passedGates) {
    process.exit(1);
}
