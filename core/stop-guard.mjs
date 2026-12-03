#!/usr/bin/env node
/**
 * AQA Harness Kit — Runtime Stop Guard (`core/stop-guard.mjs`).
 *
 * Runs `node scripts/audit-tests.mjs --changed` on turn completion (`Stop` hook).
 *  - If CRITICAL AST violations are found, returns `{ decision: "continue", reason: "..." }`
 *    to force the agent to fix them before delivering its final response.
 *  - Includes a retry circuit-breaker (`stopGuardMaxRetries`, default 2) to prevent infinite loops.
 *  - Fails open on timeout (>5s) or missing auditor script so it never wedges the session.
 */

import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_RETRIES = 2;
const RETRY_TTL_MS = 5 * 60 * 1000;

function loadStopConfig(repoRoot) {
    const cfgPath = path.join(repoRoot, 'aqa-harness.config.json');
    let hooks = {};
    if (fs.existsSync(cfgPath)) {
        try {
            const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
            if (cfg && typeof cfg.hooks === 'object') hooks = cfg.hooks;
        } catch {
            // fallback
        }
    }
    return {
        timeoutMs: Number(hooks.stopGuardTimeoutMs) || DEFAULT_TIMEOUT_MS,
        maxRetries: Number(hooks.stopGuardMaxRetries) || DEFAULT_MAX_RETRIES,
    };
}

function getRetryStateFile(repoRoot, sessionId) {
    const key = crypto.createHash('sha256').update(`${repoRoot}::${sessionId || 'default'}`).digest('hex').slice(0, 12);
    return path.join(os.tmpdir(), `aqa-stop-guard-${key}.json`);
}

function readRetryCount(stateFile) {
    if (!fs.existsSync(stateFile)) return 0;
    try {
        const data = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
        if (Date.now() - (data.updatedAt || 0) > RETRY_TTL_MS) return 0;
        return Number(data.count) || 0;
    } catch {
        return 0;
    }
}

function writeRetryCount(stateFile, count) {
    try {
        fs.writeFileSync(stateFile, JSON.stringify({ count, updatedAt: Date.now() }), 'utf8');
    } catch {
        // non-fatal
    }
}

function clearRetryCount(stateFile) {
    try {
        if (fs.existsSync(stateFile)) fs.unlinkSync(stateFile);
    } catch {
        // non-fatal
    }
}

export function evaluateStop(payload = {}, options = {}) {
    const repoRoot = options.repoRoot || process.cwd();
    const cfg = loadStopConfig(repoRoot);
    const sessionId = String(payload?.session_id || payload?.conversation_id || 'default');
    const stateFile = options.stateFile || getRetryStateFile(repoRoot, sessionId);

    const retries = readRetryCount(stateFile);
    if (payload?.stop_hook_active && retries >= cfg.maxRetries) {
        clearRetryCount(stateFile);
        return {
            decision: 'allow',
            warning: `Stop guard reached max retries (${cfg.maxRetries}); allowing turn completion to prevent infinite loop.`,
        };
    }

    const candidates = [
        path.join(repoRoot, 'scripts', 'audit-tests.mjs'),
        path.join(repoRoot, 'core', 'audit-tests.mjs'),
    ];
    const auditorPath = options.auditorPath || candidates.find((p) => fs.existsSync(p));
    if (!auditorPath) {
        return { decision: 'allow' };
    }

    const res = spawnSync('node', [auditorPath, '--changed'], {
        cwd: repoRoot,
        encoding: 'utf8',
        timeout: cfg.timeoutMs,
    });

    if (res.error && res.error.code === 'ETIMEDOUT') {
        return {
            decision: 'allow',
            warning: `Stop guard timed out after ${cfg.timeoutMs}ms (fail-open).`,
        };
    }

    if (res.status === 0) {
        clearRetryCount(stateFile);
        return { decision: 'allow' };
    }

    const output = ((res.stderr || '') + '\n' + (res.stdout || '')).trim();
    // If typescript isn't installed in a non-TS repo, fail-open instead of blocking every turn
    if (/ERR_MODULE_NOT_FOUND.*typescript/i.test(output)) {
        return { decision: 'allow', warning: 'TypeScript not installed; skipping AST stop guard.' };
    }

    if (retries >= cfg.maxRetries) {
        clearRetryCount(stateFile);
        return {
            decision: 'allow',
            warning: `Stop guard reached max retries (${cfg.maxRetries}) with remaining violations.`,
        };
    }

    writeRetryCount(stateFile, retries + 1);
    return {
        decision: 'continue',
        reason: `CRITICAL AST guardrail violations detected in changed files (attempt ${retries + 1}/${cfg.maxRetries}). Fix them before finishing:\n${output.slice(-2000)}`,
    };
}

function main() {
    let payload = {};
    try {
        const raw = fs.readFileSync(0, 'utf8');
        if (raw.trim()) payload = JSON.parse(raw);
    } catch {
        // empty or non-JSON stdin is fine
    }

    const result = evaluateStop(payload);
    console.log(JSON.stringify(result));
    process.exit(0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
    main();
}
