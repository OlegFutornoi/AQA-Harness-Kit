#!/usr/bin/env node
/**
 * Token-Efficient Failure-Only Command Runner (`npm run run:compact -- <command...>`).
 *
 * Executes any test/verify command, persists the full raw output to `logs/compact-last.log`,
 * and prints a token-efficient summary:
 *   - Exit 0 (PASS): 3-5 line summary (pass/skip totals, duration, log path).
 *   - Exit != 0 (FAIL): strips passing-test noise while PRESERVING failure headers,
 *     Expected/Received assertion diffs, error messages, and top stack frames.
 *
 * Usage:
 *   node scripts/compact-run.mjs -- <command> [args...]
 *   npm run run:compact -- npm run test:api:smoke
 */

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const rawArgs = process.argv.slice(2);
const cmdArgs = rawArgs[0] === '--' ? rawArgs.slice(1) : rawArgs;

if (cmdArgs.length === 0) {
    console.error('Usage: npm run run:compact -- <command> [args...]');
    process.exit(1);
}

const repoRoot = process.cwd();
const logsDir = path.join(repoRoot, 'logs');
fs.mkdirSync(logsDir, { recursive: true });
const logPath = path.join(logsDir, 'compact-last.log');

// Strip ANSI escape codes for clean token-efficient output
// eslint-disable-next-line no-control-regex
const ANSI_REGEX = /\u001b\[[0-9;]*[a-zA-Z]/g;
const stripAnsi = (str) => str.replace(ANSI_REGEX, '');

const startMs = Date.now();
const chunks = [];

const child = spawn(cmdArgs[0], cmdArgs.slice(1), {
    cwd: repoRoot,
    env: { ...process.env, FORCE_COLOR: '0' },
    stdio: ['inherit', 'pipe', 'pipe'],
});

child.stdout.on('data', (d) => chunks.push(d.toString('utf8')));
child.stderr.on('data', (d) => chunks.push(d.toString('utf8')));

child.on('error', (err) => {
    console.error(`COMPACT-RUN ERROR: Failed to start "${cmdArgs[0]}": ${err.message}`);
    process.exit(1);
});

child.on('close', (code) => {
    const durationSec = ((Date.now() - startMs) / 1000).toFixed(1);
    const fullRaw = chunks.join('');
    const clean = stripAnsi(fullRaw);
    fs.writeFileSync(logPath, clean, 'utf8');

    const lines = clean.split(/\r?\n/);
    const cmdLabel = cmdArgs.join(' ');
    const relLog = path.relative(repoRoot, logPath);

    // Extract summary lines (Playwright, WDIO, Mocha, ESLint, TSC, verify-*)
    const summaryRegex =
        /(\d+\s+(passed|failed|skipped|flaky|passing|failing)|RESULT:\s*(PASS|FAIL)|All matched files use Prettier|Found \d+ error)/i;
    const summaryLines = lines.filter((l) => summaryRegex.test(l.trim())).slice(-5);

    if (code === 0) {
        console.log(`PASS (${durationSec}s): ${cmdLabel}`);
        for (const s of summaryLines) {
            console.log(`  ${s.trim()}`);
        }
        console.log(`  [full log: ${relLog} (${lines.length} lines)]`);
        process.exit(0);
    }

    // Failure mode: keep high-signal diagnostic lines, drop passing noise
    console.log(`FAIL (exit ${code}, ${durationSec}s): ${cmdLabel}`);
    console.log(`Full log: ${relLog} (${lines.length} lines)`);
    console.log('─'.repeat(64));

    const PASS_NOISE_REGEX = /^\s*(✓|✔|ok \d+|\[\d+\/\d+\]\s+\[.*\]\s+›|passed\s+\()/i;
    const SIGNAL_REGEX =
        /(Error:|AssertionError|TimeoutError|ZodError|Expected:|Received:|Expected substring:|Received string:|FAIL|✖|blocker\(|issue\(|error TS\d+|^\s*\d+\)\s|^\s*at\s+)/i;

    const kept = [];
    let stackStreak = 0;

    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trim();
        if (!trimmed) continue;
        if (PASS_NOISE_REGEX.test(line)) continue;

        const isStackLine = /^\s*at\s+/.test(line);
        if (isStackLine) {
            stackStreak += 1;
            // Keep top 6 stack frames per error, skip deep node_modules noise
            if (stackStreak <= 6 && !line.includes('node_modules/')) {
                kept.push(line);
            }
            continue;
        }

        stackStreak = 0;
        if (SIGNAL_REGEX.test(line) || summaryRegex.test(trimmed)) {
            kept.push(line);
        }
    }

    const MAX_OUTPUT_LINES = 120;
    const finalLines = kept.length > 0 ? kept.slice(0, MAX_OUTPUT_LINES) : lines.slice(-60);
    for (const l of finalLines) {
        console.log(l);
    }

    if (kept.length > MAX_OUTPUT_LINES) {
        console.log(`... (${kept.length - MAX_OUTPUT_LINES} more diagnostic lines truncated; see ${relLog})`);
    }

    process.exit(code ?? 1);
});
