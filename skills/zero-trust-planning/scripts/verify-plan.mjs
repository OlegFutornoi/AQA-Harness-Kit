#!/usr/bin/env node
/**
 * Mechanical Zero-Trust Plan Verifier for AQA Harness.
 *
 * Usage:
 *   node .agents/skills/zero-trust-planning/scripts/verify-plan.mjs <path-to-plan.md>
 *
 * Exits 0 on PASS, 1 on FAIL.
 */

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const repoRoot = process.cwd();
const targetArg = process.argv[2];

if (!targetArg) {
    console.error('Usage: node .agents/skills/zero-trust-planning/scripts/verify-plan.mjs <plan.md>');
    process.exit(1);
}

const planPath = path.isAbsolute(targetArg) ? targetArg : path.resolve(repoRoot, targetArg);

if (!fs.existsSync(planPath)) {
    console.error(`FAIL: Plan file not found: ${planPath}`);
    process.exit(1);
}

const content = fs.readFileSync(planPath, 'utf8');
const lines = content.split(/\r?\n/);

const errors = [];
const warnings = [];

function addError(rule, message, lineNum = null) {
    const loc = lineNum ? ` (line ${lineNum})` : '';
    errors.push(`[${rule}]${loc} ${message}`);
}

function addWarning(rule, message, lineNum = null) {
    const loc = lineNum ? ` (line ${lineNum})` : '';
    warnings.push(`[${rule}]${loc} ${message}`);
}

// 1. Detect Plan Mode & Status
const modeMatch = content.match(/\*\*Plan Mode:\*\*\s*`?(LITE|FULL)`?/i);
const planMode = modeMatch ? modeMatch[1].toUpperCase() : 'FULL';

const statusMatch = content.match(/\*\*Plan Status:\*\*\s*`?(DRAFT|READY)`?/i);
const planStatus = statusMatch ? statusMatch[1].toUpperCase() : 'READY';

// 2. Check mandatory sections
const requiredPatterns = [
    { name: 'Source of Truth', regex: /Source of Truth:/i },
    { name: 'Goals', regex: /^##+ .*Goals/im },
    { name: 'Non-Goals', regex: /^##+ .*Non-Goals|Out of Scope/im },
    { name: 'Verified Facts (Evidence Ledger)', regex: /^##+ .*Verified Facts|Evidence Ledger/im },
    { name: 'Tasks', regex: /^##+ .*Tasks/im },
    { name: 'Review Focus', regex: /^##+ .*Review Focus/im },
];

for (const req of requiredPatterns) {
    if (!req.regex.test(content)) {
        addError('MISSING_SECTION', `Missing mandatory section: "${req.name}"`);
    }
}

// 3. Ensure Non-Goals has at least one real bullet item
let nonGoalsStart = lines.findIndex((l) => /^##+\s+(Non-Goals|Out of Scope)\b/i.test(l));
if (nonGoalsStart === -1) {
    nonGoalsStart = lines.findIndex((l) => /^##+ .*(Non-Goals|Out of Scope)/i.test(l));
}
if (nonGoalsStart !== -1) {
    let bulletCount = 0;
    for (let i = nonGoalsStart + 1; i < lines.length; i++) {
        if (/^##+ /.test(lines[i])) break;
        if (/^\s*[-*]\s+\S+/.test(lines[i])) {
            bulletCount++;
        }
    }
    if (bulletCount === 0) {
        addError(
            'EMPTY_NON_GOALS',
            'Non-Goals / Out of Scope section must contain at least one concrete bullet item.',
            nonGoalsStart + 1,
        );
    }
}

// 4. Verify Evidence Ledger has at least one VERIFIED row
const ledgerStart = lines.findIndex((l) => /^##+ .*(Verified Facts|Evidence Ledger)/i.test(l));
if (ledgerStart !== -1) {
    let verifiedRows = 0;
    for (let i = ledgerStart + 1; i < lines.length; i++) {
        if (/^##+ /.test(lines[i])) break;
        if (/\|.*VERIFIED.*\|/i.test(lines[i]) && !/UNVERIFIED/i.test(lines[i])) {
            verifiedRows++;
        }
    }
    if (verifiedRows === 0) {
        addError(
            'NO_VERIFIED_EVIDENCE',
            'Evidence Ledger has 0 VERIFIED rows. Ground at least one real endpoint, file, or schema before finalizing.',
            ledgerStart + 1,
        );
    }
}

// 5. Verify referenced EXISTING files actually exist on disk
const existingFileLineRegex = /^\s*[-*]?\s*(?:Modify|Update|Edit|Read|Uses|Existing)\s*:\s*`([^`]+)`/i;
const existingPaths = new Set();

for (let i = 0; i < lines.length; i++) {
    const match = lines[i].match(existingFileLineRegex);
    if (!match) continue;

    // Strip optional line range suffix like `:123-145` or `#L10`
    const rawPath = match[1].trim().replace(/(:\d+(-\d+)?|#L\d+(-L\d+)?)$/, '');
    if (rawPath.includes('<') || rawPath.includes('*')) {
        addWarning('WILDCARD_PATH', `Placeholder or glob path in existing reference: "${rawPath}"`, i + 1);
        continue;
    }
    existingPaths.add(rawPath);

    const fullPath = path.resolve(repoRoot, rawPath);
    if (!fs.existsSync(fullPath)) {
        addError('MISSING_FILE', `Referenced existing file does not exist on disk: "${rawPath}"`, i + 1);
    }
}

// 6. Check for unresolved blockers / placeholders in READY plans
const blockerRegex = /(\[UNVERIFIED[^\]]*\]|\bTBD\b|\bTODO\b|\?\?\?)/;
for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    // Ignore fenced code block examples or headings describing the rule
    if (/^\s*```/.test(line)) continue;
    const match = line.match(blockerRegex);
    if (match) {
        if (planStatus === 'READY') {
            addError(
                'UNRESOLVED_BLOCKER',
                `Plan Status is READY but contains unresolved marker "${match[1]}". Resolve or set Plan Status: DRAFT.`,
                i + 1,
            );
        } else {
            addWarning('DRAFT_BLOCKER', `Unresolved marker "${match[1]}" (allowed while DRAFT).`, i + 1);
        }
    }
}

// 7. Checkboxes and verification commands
const checkboxMatches = content.match(/^\s*-\s*\[[ xX]\]\s+/gm) || [];
if (checkboxMatches.length === 0) {
    addError('NO_TASKS', 'Plan must include ordered actionable checkboxes (`- [ ]`).');
}

const hasVerifyCommand = /(npm run |npx |node |playwright |wdio )/.test(content);
if (!hasVerifyCommand) {
    addError('NO_VERIFICATION_CMD', 'Plan must include at least one concrete runnable verification command.');
}

// 8. Check for duplicate Test Case IDs against docs/test-registry.json (only for newly created specs)
const registryPath = path.resolve(repoRoot, 'docs/test-registry.json');
if (fs.existsSync(registryPath)) {
    try {
        const registry = JSON.parse(fs.readFileSync(registryPath, 'utf8'));
        const existingIds = new Map();
        for (const t of registry.tests || []) {
            if (t.id) existingIds.set(t.id.toUpperCase(), t.file || 'unknown');
        }

        // Collect paths marked as Modify so we don't flag IDs belonging to specs being modified
        const modifiedSpecFiles = new Set([...existingPaths].map((p) => p.replace(/^\.\//, '')));

        const idRegex = /\[([A-Z]{2,6}-[A-Z0-9]+-\d{3,4})\]/g;
        const seenInPlan = new Map();

        for (let i = 0; i < lines.length; i++) {
            let m;
            while ((m = idRegex.exec(lines[i])) !== null) {
                const id = m[1].toUpperCase();
                // Ignore template placeholders like PREFIX-FEATURE-001
                if (id.startsWith('PREFIX-')) continue;

                if (existingIds.has(id)) {
                    const ownerFile = existingIds.get(id);
                    if (!modifiedSpecFiles.has(ownerFile)) {
                        addError(
                            'DUPLICATE_TEST_ID',
                            `Test Case ID [${id}] already exists in registry (${ownerFile}). Pick a new ID or list that spec under Modify:.`,
                            i + 1,
                        );
                    }
                }

                if (!seenInPlan.has(id)) {
                    seenInPlan.set(id, i + 1);
                }
            }
        }
    } catch (err) {
        addWarning('REGISTRY_PARSE', `Could not parse docs/test-registry.json: ${err.message}`);
    }
}

// 9. FULL mode mandatory check: Architectural Trade-offs with at least 2 options compared
if (planMode === 'FULL') {
    const tradeoffsStart = lines.findIndex((l) => /^##+ .*(Trade-offs|Alternatives|Architecture)/i.test(l));
    if (tradeoffsStart === -1) {
        addError(
            'MISSING_TRADEOFFS',
            'FULL mode plan MUST include an "Architectural Trade-offs" section comparing at least 2 options (prevents naive hardcoding).',
        );
    } else {
        let optionBullets = 0;
        for (let i = tradeoffsStart + 1; i < lines.length; i++) {
            if (/^##+ /.test(lines[i])) break;
            if (/^\s*[-*]\s+\S+/.test(lines[i])) optionBullets += 1;
        }
        if (optionBullets < 2) {
            addError(
                'INSUFFICIENT_TRADEOFFS',
                'FULL mode "Architectural Trade-offs" must compare at least 2 concrete options (e.g. Option A Chosen vs Option B Rejected).',
                tradeoffsStart + 1,
            );
        }
    }
}

// Output report
console.log(`\nZero-Trust Plan Verification: ${path.relative(repoRoot, planPath)}`);
console.log(`Mode: ${planMode} | Status: ${planStatus} | Checkboxes: ${checkboxMatches.length}`);
console.log('─'.repeat(64));

if (warnings.length > 0) {
    console.log(`WARNINGS (${warnings.length}):`);
    for (const w of warnings) console.log(`  ⚠ ${w}`);
}

if (errors.length > 0) {
    console.log(`ERRORS (${errors.length}):`);
    for (const e of errors) console.log(`  ✖ ${e}`);
    console.log('\nRESULT: FAIL');
    process.exit(1);
}

console.log('RESULT: PASS (0 errors)');
process.exit(0);
