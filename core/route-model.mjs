#!/usr/bin/env node
/**
 * AQA Harness Kit — 5-Axis Model Router (`core/route-model.mjs`).
 *
 * Classifies tasks across 5 dimensions (1..5 scale):
 *   - Reasoning: algorithmic/debugging/contract/security depth
 *   - BlastRadius: risk of touched directories (`shared/`, `config/`, `scripts/` vs single spec)
 *   - VerificationCost: expensive E2E/mobile suites vs fast lint/unit checks
 *   - Ambiguity: open-ended investigation vs well-specified task
 *   - FanOut: multi-file / parallel / bulk refactoring scope
 *
 * Applies Hardest-Dimension Overrides (e.g., security/reviewer -> `pro`, bulk refactor -> `flash`),
 * while respecting explicit overrides from `aqa-harness.config.json` or CLI/orchestrator args.
 */

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

function clampScore(val) {
    return Math.max(1, Math.min(5, Math.round(val)));
}

export function loadRoutingConfig(repoRoot = process.cwd()) {
    const cfgPath = path.join(repoRoot, 'aqa-harness.config.json');
    if (!fs.existsSync(cfgPath)) return { enabled: true, defaultTier: 'inherit' };
    try {
        const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
        return {
            enabled: cfg.routing?.enabled !== false,
            defaultTier: cfg.routing?.defaultTier || 'inherit',
        };
    } catch {
        return { enabled: true, defaultTier: 'inherit' };
    }
}

export function routeModel(params = {}, repoRoot = process.cwd()) {
    const task = String(params.task || '').trim();
    const phase = String(params.phase || 'author').trim().toLowerCase();
    const mode = String(params.mode || 'full').trim().toLowerCase();
    const files = Array.isArray(params.files) ? params.files : [];
    const explicitOverride = params.explicitModel ? String(params.explicitModel).trim().toLowerCase() : '';
    const parallelCount = Number(params.parallelCount || 0);

    if (explicitOverride && explicitOverride !== 'auto') {
        return {
            tier: explicitOverride === 'inherit' ? null : explicitOverride,
            scores: null,
            weightedScore: null,
            overrideReason: `EXPLICIT_OVERRIDE (${explicitOverride})`,
        };
    }

    const cfg = loadRoutingConfig(repoRoot);
    if (!cfg.enabled) {
        return {
            tier: cfg.defaultTier === 'inherit' ? null : cfg.defaultTier,
            scores: null,
            weightedScore: null,
            overrideReason: 'ROUTING_DISABLED',
        };
    }

    const text = task.toLowerCase();
    const isSecurity = /\b(auth|token|secret|401|403|security|rbac|xss|sql|injection|hmac|sandbox)\b/.test(text);
    const isArchitecture = /\b(architect|orchestrator|migration|schema|contract|zod|openapi|investigat|debug|flak)\b/.test(text);
    const isBulkRefactor = /\b(refactor|rename|cleanup|migrate|bulk|format|lint)\b/.test(text);
    const isTrivial = /\b(typo|comment|readme|docs?|formatting)\b/.test(text) && !isSecurity && !isArchitecture;

    // 1. Reasoning (1..5)
    let reasoning = 2;
    if (isSecurity || isArchitecture || phase === 'reviewer' || phase === 'grounding') reasoning = 4;
    if (isSecurity && isArchitecture) reasoning = 5;
    if (isTrivial) reasoning = 1;

    // 2. BlastRadius (1..5)
    let blastRadius = 2;
    const hasHighRiskFile = files.some((f) => /^(shared\/|config\/|scripts\/|package\.json|\.github\/)/.test(f));
    const hasMedRiskFile = files.some((f) => /(\/screens\/|\/pages\/|^tests\/e2e\/)/.test(f));
    if (hasHighRiskFile || /\b(shared|config|scripts|core)\b/.test(text)) blastRadius = 4;
    else if (hasMedRiskFile) blastRadius = 3;
    else if (isTrivial) blastRadius = 1;

    // 3. VerificationCost (1..5)
    let verificationCost = mode === 'lite' ? 2 : 3;
    if (/\b(e2e|mobile|ios|android|appium|repeat-each|playwright)\b/.test(text)) verificationCost = 4;
    if (isTrivial) verificationCost = 1;

    // 4. Ambiguity (1..5)
    let ambiguity = mode === 'lite' ? 2 : 3;
    if (/\b(why|investigate|root cause|unknown|flaky|intermittent)\b/.test(text)) ambiguity = 4;
    if (/\b(feat:|add test|typo)\b/.test(text) && task.length > 20) ambiguity = 2;

    // 5. FanOut (1..5)
    let fanOut = 1;
    if (parallelCount >= 3 || files.length >= 8 || isBulkRefactor) fanOut = 4;
    else if (parallelCount >= 2 || files.length >= 3) fanOut = 3;

    const scores = {
        Reasoning: clampScore(reasoning),
        BlastRadius: clampScore(blastRadius),
        VerificationCost: clampScore(verificationCost),
        Ambiguity: clampScore(ambiguity),
        FanOut: clampScore(fanOut),
    };

    const weightedScore = Number(
        (
            scores.Reasoning * 0.3 +
            scores.BlastRadius * 0.25 +
            scores.VerificationCost * 0.15 +
            scores.Ambiguity * 0.2 +
            scores.FanOut * 0.1
        ).toFixed(2)
    );

    // Hardest-Dimension Overrides
    let tier;
    let overrideReason = null;

    if (phase === 'reviewer' || isSecurity) {
        tier = 'pro';
        overrideReason = phase === 'reviewer' ? 'HARDEST_DIM_REVIEWER' : 'HARDEST_DIM_SECURITY';
    } else if (isBulkRefactor && scores.FanOut >= 4 && scores.Reasoning <= 3 && scores.BlastRadius <= 3) {
        tier = 'flash';
        overrideReason = 'HARDEST_DIM_BULK_REFACTOR';
    } else if (scores.Reasoning <= 1 && scores.BlastRadius <= 1 && scores.Ambiguity <= 2) {
        tier = 'flash_lite';
        overrideReason = 'TRIVIAL_TASK';
    } else if (Math.max(scores.Reasoning, scores.BlastRadius, scores.Ambiguity) >= 4 || weightedScore >= 3.5) {
        tier = 'pro';
    } else if (weightedScore >= 2.2 || mode === 'full') {
        tier = 'flash';
    } else {
        tier = 'flash_lite';
    }

    return { tier, scores, weightedScore, overrideReason };
}

function main() {
    const args = process.argv.slice(2);
    const getArg = (prefix) => {
        const found = args.find((a) => a.startsWith(prefix));
        return found ? found.slice(prefix.length) : '';
    };

    const task = getArg('--task=');
    const phase = getArg('--phase=') || 'author';
    const mode = getArg('--mode=') || 'full';
    const filesRaw = getArg('--files=');
    const files = filesRaw ? filesRaw.split(',').map((s) => s.trim()).filter(Boolean) : [];
    const parallelCount = Number(getArg('--parallel=') || 0);
    const explicitModel = getArg('--model=');

    const decision = routeModel({ task, phase, mode, files, parallelCount, explicitModel });
    console.log(JSON.stringify(decision, null, 2));
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
    main();
}
