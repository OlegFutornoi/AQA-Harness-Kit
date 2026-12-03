#!/usr/bin/env node
/**
 * AQA Harness Kit — Configuration & Environment Doctor (`core/harness-doctor.mjs`).
 *
 * Eliminates silent config-typo fallbacks by validating `aqa-harness.config.json`
 * against a strict schema (flagging unknown keys, invalid enums, and bad types)
 * and verifying runtime prerequisites (`node`, `python3`, `.agents/hooks.json`,
 * `security-policy.json`, `.husky/pre-commit`).
 *
 * Usage:
 *   node scripts/harness-doctor.mjs [--config <path>] [--json] [--strict]
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

const ALLOWED_SCHEMA = {
    $schema: 'string',
    projectName: 'string',
    stack: {
        language: 'string',
        layers: { api: 'boolean', web: 'boolean', mobile: 'boolean', e2e: 'boolean' },
    },
    paths: {
        testsRoot: 'string',
        apiTestsDir: 'string',
        webTestsDir: 'string',
        mobileTestsDir: 'string',
        e2eTestsDir: 'string',
        sharedDir: 'string',
        schemasPattern: 'string',
        httpClientFile: 'string',
        plansDir: 'string',
        rules: 'array',
        generatedDiffPrefixes: 'array',
    },
    authors: { default: 'string', valid: 'array' },
    models: {
        grounding: ['inherit', 'flash_lite', 'flash', 'pro', 'auto'],
        author: ['inherit', 'flash_lite', 'flash', 'pro', 'auto'],
        author_fix: ['inherit', 'flash_lite', 'flash', 'pro', 'auto'],
        reviewer: ['inherit', 'flash_lite', 'flash', 'pro', 'auto'],
    },
    budgets: { maxWallSeconds: 'number', maxEstimatedTokens: 'number', maxCostUsd: 'number' },
    sandbox: {
        mode: ['local', 'docker'],
        dockerImage: 'string',
        readonlyGate: 'boolean',
        network: ['none', 'bridge'],
    },
    telemetry: { otlpEndpoint: 'string', memorySyncUrl: 'string' },
    commands: {
        preGateSync: 'array',
        verify: 'string',
        infraTests: 'string',
        mutationCheck: 'string',
        affectedSelector: 'string',
        openapiSync: 'string',
        openapiLookupHint: 'string',
    },
    openapi: { maxAgeHours: 'number', caches: 'array' },
    audit: {
        scanRoots: 'array',
        extraFuzzTokens: 'array',
        bannedTableRowSelectorRegex: 'string',
        mobileScreenPattern: 'string',
    },
    tags: { productTags: 'array', suiteTags: 'array', safetyTags: 'array' },
    hooks: {
        maxReadBytes: 'number',
        maxReadLines: 'number',
        protectedPaths: 'array',
        stopGuardTimeoutMs: 'number',
        stopGuardMaxRetries: 'number',
    },
    knowledge: {
        cacheDir: 'string',
        ttlHours: 'number',
        uiSources: 'array',
        apiSources: 'array',
    },
    routing: { enabled: 'boolean', defaultTier: ['inherit', 'flash_lite', 'flash', 'pro'] },
    gates: {
        playwright: { repeatEach: 'number', workers: 'number', reportPath: 'string' },
    },
};

export function validateHarnessConfig(cfg, schema = ALLOWED_SCHEMA, prefix = '') {
    const errors = [];
    if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) {
        return [`${prefix || 'config'} must be a JSON object.`];
    }

    for (const [key, val] of Object.entries(cfg)) {
        const fullKey = prefix ? `${prefix}.${key}` : key;
        if (!(key in schema)) {
            errors.push(`Unknown config key "${fullKey}" (possible typo — will be ignored at runtime).`);
            continue;
        }
        const expected = schema[key];
        if (Array.isArray(expected)) {
            if (!expected.includes(val)) {
                errors.push(`Invalid value for "${fullKey}": "${val}". Allowed: ${expected.join(', ')}.`);
            }
        } else if (typeof expected === 'string') {
            const ok =
                expected === 'array'
                    ? Array.isArray(val)
                    : expected === 'number'
                      ? typeof val === 'number' && Number.isFinite(val)
                      : typeof val === expected;
            if (!ok) {
                errors.push(`Invalid type for "${fullKey}": expected ${expected}, got ${Array.isArray(val) ? 'array' : typeof val}.`);
            }
        } else if (typeof expected === 'object') {
            errors.push(...validateHarnessConfig(val, expected, fullKey));
        }
    }
    return errors;
}

export function runDoctor({ repoRoot = process.cwd(), configPath = '' } = {}) {
    const errors = [];
    const warnings = [];
    const checks = [];

    // 1. Node & Python versions
    const nodeMajor = Number(process.versions.node.split('.')[0]);
    if (nodeMajor < 18) errors.push(`Node.js >= 18 required (found ${process.versions.node}).`);
    else checks.push(`node ${process.versions.node}`);

    const py = spawnSync('python3', ['--version'], { encoding: 'utf8' });
    if (py.status !== 0) {
        errors.push('python3 not found on PATH (required for qa-orchestrator.py).');
    } else {
        checks.push((py.stdout || py.stderr || '').trim());
    }

    // 2. Config validation
    const cfgAbs = configPath
        ? path.resolve(repoRoot, configPath)
        : path.join(repoRoot, 'aqa-harness.config.json');
    if (fs.existsSync(cfgAbs)) {
        try {
            const parsed = JSON.parse(fs.readFileSync(cfgAbs, 'utf8'));
            const cfgErrors = validateHarnessConfig(parsed);
            if (cfgErrors.length > 0) {
                errors.push(...cfgErrors);
            } else {
                checks.push(`config valid (${path.relative(repoRoot, cfgAbs)})`);
            }
        } catch (err) {
            errors.push(`Malformed JSON in ${cfgAbs}: ${err.message}`);
        }
    } else {
        warnings.push(`Config file not found: ${path.relative(repoRoot, cfgAbs)}`);
    }

    // 3. Shared security policy
    const policyExists =
        fs.existsSync(path.join(repoRoot, 'scripts/security-policy.json')) ||
        fs.existsSync(path.join(repoRoot, 'core/security-policy.json'));
    if (!policyExists) {
        warnings.push('security-policy.json not found in scripts/ or core/ (guards will use built-in fallback).');
    } else {
        checks.push('security-policy.json present');
    }

    // 4. Runtime hooks
    const hooksPath = path.join(repoRoot, '.agents/hooks.json');
    if (fs.existsSync(hooksPath)) {
        try {
            JSON.parse(fs.readFileSync(hooksPath, 'utf8'));
            checks.push('.agents/hooks.json valid');
        } catch (err) {
            errors.push(`Malformed .agents/hooks.json: ${err.message}`);
        }
    } else if (!fs.existsSync(path.join(repoRoot, 'templates/hooks.json'))) {
        warnings.push('.agents/hooks.json not installed.');
    }

    // 5. Pre-commit hook executable bit (if husky installed)
    const huskyHook = path.join(repoRoot, '.husky/pre-commit');
    if (fs.existsSync(huskyHook) && process.platform !== 'win32') {
        const mode = fs.statSync(huskyHook).mode;
        if ((mode & 0o111) === 0) {
            warnings.push('.husky/pre-commit is not executable (run `chmod +x .husky/pre-commit`).');
        } else {
            checks.push('.husky/pre-commit executable');
        }
    }

    return {
        status: errors.length > 0 ? 'FAIL' : 'PASS',
        checks,
        warnings,
        errors,
    };
}

function main() {
    const args = process.argv.slice(2);
    const jsonOut = args.includes('--json');
    const strict = args.includes('--strict');
    const cfgIdx = args.indexOf('--config');
    const configPath = cfgIdx !== -1 && args[cfgIdx + 1] ? args[cfgIdx + 1] : '';

    const report = runDoctor({ repoRoot: process.cwd(), configPath });
    const failed = report.errors.length > 0 || (strict && report.warnings.length > 0);
    if (failed) report.status = 'FAIL';

    if (jsonOut) {
        console.log(JSON.stringify(report, null, 2));
    } else {
        console.log(`\nAQA Harness Doctor — ${report.status}`);
        console.log(`Checks: ${report.checks.join(' | ') || '(none)'}`);
        for (const w of report.warnings) console.log(`  ⚠ ${w}`);
        for (const e of report.errors) console.error(`  ✖ ${e}`);
    }
    process.exit(failed ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
    main();
}
