#!/usr/bin/env node
/**
 * Mechanical Zero-Trust Diff Verifier for AQA Harness.
 *
 * Performs deterministic pre-review checks on real git changes:
 *   1. Blast-radius / risk classification (LOW / MEDIUM / HIGH)
 *   2. Stacked-diff size guardrail (files & line churn)
 *   3. Spec-vs-Diff compliance against an optional active plan (--plan)
 *   4. TypeScript AST test-strength & anti-cheat checks on changed .ts/.spec.ts files
 *   5. Fast secret/token leak scan
 *
 * Usage:
 *   node .agents/skills/zero-trust-review/scripts/verify-diff.mjs [--base <ref>] [--plan <plan.md>] [--strict]
 *
 * Exits 0 on PASS (0 blockers), 1 on FAIL.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import ts from 'typescript';

const repoRoot = process.cwd();
const args = process.argv.slice(2);

let baseRef = null;
let planArg = null;
let strictMode = false;

for (let i = 0; i < args.length; i++) {
    if (args[i] === '--base' && args[i + 1]) {
        baseRef = args[++i];
    } else if (args[i] === '--plan' && args[i + 1]) {
        planArg = args[++i];
    } else if (args[i] === '--strict') {
        strictMode = true;
    } else if (args[i] === '--help' || args[i] === '-h') {
        console.log(
            'Usage: node .agents/skills/zero-trust-review/scripts/verify-diff.mjs [--base <ref>] [--plan <plan.md>] [--strict]',
        );
        process.exit(0);
    }
}

const blockers = [];
const warnings = [];

function addBlocker(tag, file, line, message) {
    const loc = file ? `${file}${line ? `:${line}` : ''} — ` : '';
    blockers.push(`blocker(${tag}): ${loc}${message}`);
}

function addWarning(tag, file, line, message) {
    const loc = file ? `${file}${line ? `:${line}` : ''} — ` : '';
    warnings.push(`issue(${tag}): ${loc}${message}`);
}

function git(cmdArgs) {
    return execFileSync('git', cmdArgs, { cwd: repoRoot, encoding: 'utf8' }).trimEnd();
}

// 1. Gather changed files & line churn
const changedFilesSet = new Set();
let linesAdded = 0;
let linesDeleted = 0;

const IGNORED_GENERATED_REGEX = /^(docs\/test-registry\.(md|json)|wiki\/|package-lock\.json|pnpm-lock\.yaml)/;

try {
    if (baseRef) {
        const nameOnly = git(['diff', '--name-only', `${baseRef}...HEAD`]);
        for (const f of nameOnly.split(/\r?\n/).filter(Boolean)) changedFilesSet.add(f);

        const numstat = git(['diff', '--numstat', `${baseRef}...HEAD`]);
        for (const line of numstat.split(/\r?\n/).filter(Boolean)) {
            const [add, del, file] = line.split('\t');
            if (!file || IGNORED_GENERATED_REGEX.test(file)) continue;
            linesAdded += Number.parseInt(add, 10) || 0;
            linesDeleted += Number.parseInt(del, 10) || 0;
        }
    } else {
        // Working tree: staged + unstaged + untracked
        const status = git(['status', '--porcelain=v1', '-uall']);
        for (const line of status.split(/\r?\n/).filter(Boolean)) {
            const code = line.slice(0, 2);
            if (code.includes('D')) continue; // deleted files not scanned for AST
            let filePath = line.slice(3).trim();
            if (filePath.includes(' -> ')) {
                filePath = filePath.split(' -> ')[1].trim();
            }
            if (filePath.startsWith('"') && filePath.endsWith('"')) {
                filePath = filePath.slice(1, -1);
            }
            changedFilesSet.add(filePath);
        }

        const numstat = git(['diff', '--numstat', 'HEAD']);
        for (const line of numstat.split(/\r?\n/).filter(Boolean)) {
            const [add, del, file] = line.split('\t');
            if (!file || IGNORED_GENERATED_REGEX.test(file)) continue;
            linesAdded += Number.parseInt(add, 10) || 0;
            linesDeleted += Number.parseInt(del, 10) || 0;
        }

        // Count lines of untracked non-generated files
        const untracked = git(['ls-files', '--others', '--exclude-standard']);
        for (const file of untracked.split(/\r?\n/).filter(Boolean)) {
            if (IGNORED_GENERATED_REGEX.test(file)) continue;
            const full = path.resolve(repoRoot, file);
            if (fs.existsSync(full) && fs.statSync(full).isFile()) {
                const count = fs.readFileSync(full, 'utf8').split(/\r?\n/).length;
                linesAdded += count;
            }
        }
    }
} catch (err) {
    console.error(`FAIL: Unable to inspect git diff: ${err.message}`);
    process.exit(1);
}

const changedFiles = [...changedFilesSet].sort();
const nonGeneratedFiles = changedFiles.filter((f) => !IGNORED_GENERATED_REGEX.test(f));
const codeFiles = nonGeneratedFiles.filter((f) => /\.(ts|tsx|js|mjs|cjs|py)$/.test(f));

// 2. Blast-Radius / Risk Triage
const HIGH_RISK_REGEX = /^(shared\/|config\/|scripts\/|package\.json|eslint\.config\.mjs|tsconfig\.json|\.github\/)/;
const MEDIUM_RISK_REGEX = /(\/screens\/|\/pages\/|^tests\/e2e\/)/;

const highRiskFiles = nonGeneratedFiles.filter((f) => HIGH_RISK_REGEX.test(f));
const mediumRiskFiles = nonGeneratedFiles.filter((f) => !HIGH_RISK_REGEX.test(f) && MEDIUM_RISK_REGEX.test(f));

let riskLevel = 'LOW_RISK';
if (highRiskFiles.length > 0) {
    riskLevel = 'HIGH_RISK';
} else if (mediumRiskFiles.length > 0) {
    riskLevel = 'MEDIUM_RISK';
}

// 3. Stacked-Diff Size Guardrail
const MAX_CODE_FILES = 10;
const MAX_CHURN_LINES = 600;
const totalChurn = linesAdded + linesDeleted;

if (codeFiles.length > MAX_CODE_FILES) {
    addWarning(
        'stacked-diff',
        null,
        null,
        `Diff touches ${codeFiles.length} code files (recommended <= ${MAX_CODE_FILES}). Consider splitting into smaller stacked diffs.`,
    );
}
if (totalChurn > MAX_CHURN_LINES) {
    addWarning(
        'stacked-diff',
        null,
        null,
        `Diff churn is +${linesAdded}/-${linesDeleted} (${totalChurn} lines, recommended <= ${MAX_CHURN_LINES}). Consider vertical slicing.`,
    );
}

// 4. Spec-vs-Diff Compliance (when --plan is provided)
let planSummary = null;
if (planArg) {
    const planFullPath = path.isAbsolute(planArg) ? planArg : path.resolve(repoRoot, planArg);
    const planRelPath = path.relative(repoRoot, planFullPath);

    if (!fs.existsSync(planFullPath)) {
        addBlocker('spec', planArg, null, 'Specified plan file does not exist.');
    } else {
        const planText = fs.readFileSync(planFullPath, 'utf8');
        const planLines = planText.split(/\r?\n/);

        const plannedFiles = new Set();
        const fileRefRegex = /^\s*[-*]?\s*(?:Create|Modify|Update|Edit|Test)\s*:\s*`([^`]+)`/i;
        for (const l of planLines) {
            const m = l.match(fileRefRegex);
            if (!m) continue;
            const cleaned = m[1].trim().replace(/(:\d+(-\d+)?|#L\d+(-L\d+)?)$/, '');
            if (!cleaned.includes('<') && !cleaned.includes('*')) {
                plannedFiles.add(cleaned.replace(/^\.\//, ''));
            }
        }

        const doneBoxes = (planText.match(/^\s*-\s*\[[xX]\]\s+/gm) || []).length;
        const openBoxes = (planText.match(/^\s*-\s*\[\s\]\s+/gm) || []).length;
        planSummary = `${doneBoxes}/${doneBoxes + openBoxes} checkboxes done`;

        if (openBoxes > 0) {
            addWarning(
                'spec',
                planRelPath,
                null,
                `${openBoxes} unchecked plan step(s) remain (- [ ]). Mark completed steps [x] or confirm intentional partial diff.`,
            );
        }

        if (plannedFiles.size > 0) {
            for (const f of codeFiles) {
                if (f === planRelPath) continue;
                if (!plannedFiles.has(f)) {
                    addWarning(
                        'scope',
                        f,
                        null,
                        `Modified code file is NOT listed in ${planRelPath}. Verify this is not unintended scope creep.`,
                    );
                }
            }
        }
    }
}

// 5. AST Test-Strength, Error-Handling & Secret Checks on Changed Files
const ASSERTION_CALL_REGEX = /^(expect|assert|verify|check|should)/i;
const ASSERTION_METHOD_REGEX = /^(parse|safeParse|strictEqual|deepStrictEqual|ok|fail|throws|rejects)$/i;
const SECRET_PATTERNS = [
    { name: 'Private Key', regex: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
    { name: 'Hardcoded Bearer JWT', regex: /Bearer\s+eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ },
    { name: 'Hardcoded AWS Key', regex: /\bAKIA[0-9A-Z]{16}\b/ },
];

function getLine(sf, node) {
    return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

function getCallName(expr) {
    if (ts.isIdentifier(expr)) return expr.text;
    if (ts.isPropertyAccessExpression(expr)) return expr.name.text;
    return '';
}

function isTestCall(node) {
    if (!ts.isCallExpression(node)) return false;
    const expr = node.expression;
    if (ts.isIdentifier(expr) && (expr.text === 'test' || expr.text === 'it')) return true;
    if (ts.isPropertyAccessExpression(expr)) {
        const obj = expr.expression;
        if (ts.isIdentifier(obj) && (obj.text === 'test' || obj.text === 'it')) {
            return expr.name.text === 'only' || expr.name.text === 'skip' || expr.name.text === 'fixme';
        }
    }
    return false;
}

function subtreeHasAssertion(node) {
    let found = false;
    function visit(n) {
        if (found) return;
        if (ts.isCallExpression(n)) {
            const name = getCallName(n.expression);
            if (ASSERTION_CALL_REGEX.test(name) || ASSERTION_METHOD_REGEX.test(name)) {
                found = true;
                return;
            }
            // Also check full expression text for things like `expect.soft(` or `assertStatus(`
            if (ts.isPropertyAccessExpression(n.expression) && ts.isIdentifier(n.expression.expression)) {
                if (ASSERTION_CALL_REGEX.test(n.expression.expression.text)) {
                    found = true;
                    return;
                }
            }
        }
        ts.forEachChild(n, visit);
    }
    visit(node);
    return found;
}

function hasIfWithoutElseAncestor(node, stopNode) {
    let cur = node.parent;
    while (cur && cur !== stopNode) {
        if (ts.isIfStatement(cur) && !cur.elseStatement) {
            // Only flag if node is inside the `thenStatement`, not the condition
            if (node.getStart() >= cur.thenStatement.getStart() && node.getEnd() <= cur.thenStatement.getEnd()) {
                return cur;
            }
        }
        cur = cur.parent;
    }
    return null;
}

for (const relFile of nonGeneratedFiles) {
    const fullPath = path.resolve(repoRoot, relFile);
    if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) continue;

    // Skip this verifier itself from secret regex self-matching
    if (relFile.endsWith('verify-diff.mjs')) continue;

    const raw = fs.readFileSync(fullPath, 'utf8');

    // Secret scan on all changed text files
    const textLines = raw.split(/\r?\n/);
    for (let i = 0; i < textLines.length; i++) {
        for (const sp of SECRET_PATTERNS) {
            if (sp.regex.test(textLines[i])) {
                addBlocker('security', relFile, i + 1, `Potential ${sp.name} detected in changed file.`);
            }
        }
    }

    // AST checks only on TypeScript / JS files
    if (!/\.(ts|tsx|mjs|js)$/.test(relFile)) continue;

    const isSpec = /\.spec\.ts$/.test(relFile);
    const sf = ts.createSourceFile(relFile, raw, ts.ScriptTarget.Latest, true);
    let staticTestBlockCount = 0;

    function isInsideLoop(node) {
        let cur = node.parent;
        while (cur) {
            if (
                ts.isForStatement(cur) ||
                ts.isForOfStatement(cur) ||
                ts.isForInStatement(cur) ||
                ts.isWhileStatement(cur)
            ) {
                return true;
            }
            if (
                ts.isCallExpression(cur) &&
                ts.isPropertyAccessExpression(cur.expression) &&
                (cur.expression.name.text === 'forEach' || cur.expression.name.text === 'map')
            ) {
                return true;
            }
            cur = cur.parent;
        }
        return false;
    }

    function walk(node) {
        // Debugger statements
        if (ts.isDebuggerStatement(node)) {
            addBlocker('debug', relFile, getLine(sf, node), 'Leftover `debugger` statement.');
        }

        // Empty catch blocks
        if (ts.isCatchClause(node) && node.block.statements.length === 0) {
            addBlocker('error-handling', relFile, getLine(sf, node), 'Empty `catch {}` block silently swallows errors.');
        }

        // Spec-specific checks
        if (isSpec && ts.isCallExpression(node)) {
            const expr = node.expression;

            // .only / .skip detection
            if (ts.isPropertyAccessExpression(expr)) {
                const prop = expr.name.text;
                const target = ts.isIdentifier(expr.expression) ? expr.expression.text : '';
                if ((target === 'test' || target === 'it' || target === 'describe') && prop === 'only') {
                    addBlocker('debug', relFile, getLine(sf, node), `Focused test \`${target}.only(...)\` left in spec.`);
                }
                if ((target === 'test' || target === 'it' || target === 'describe') && prop === 'skip') {
                    addWarning(
                        'test-strength',
                        relFile,
                        getLine(sf, node),
                        `Skipped test \`${target}.skip(...)\` found. Confirm this is intentional.`,
                    );
                }
            }

            // Test block assertion strength + ADR-001 scalability check
            if (isTestCall(node) && node.arguments.length >= 2) {
                if (!isInsideLoop(node)) {
                    staticTestBlockCount += 1;
                }
                const callback = node.arguments[node.arguments.length - 1];
                if (ts.isArrowFunction(callback) || ts.isFunctionExpression(callback)) {
                    const testTitle = ts.isStringLiteralLike(node.arguments[0]) ? node.arguments[0].text : '<dynamic>';
                    if (!subtreeHasAssertion(callback.body)) {
                        addBlocker(
                            'test-strength',
                            relFile,
                            getLine(sf, node),
                            `Test "${testTitle}" has 0 assertions (no expect/assert/parse/verify call).`,
                        );
                    } else {
                        // Check for conditional expect() hidden inside if (...) without else
                        let flaggedConditional = false;
                        function checkConditionalExpect(n) {
                            if (flaggedConditional) return;
                            if (ts.isCallExpression(n) && getCallName(n.expression) === 'expect') {
                                const ifNode = hasIfWithoutElseAncestor(n, callback.body);
                                if (ifNode) {
                                    flaggedConditional = true;
                                    addWarning(
                                        'test-strength',
                                        relFile,
                                        getLine(sf, n),
                                        `Conditional \`expect()\` inside \`if\` without \`else\` in "${testTitle}" — verify test cannot pass vacuously.`,
                                    );
                                }
                            }
                            ts.forEachChild(n, checkConditionalExpect);
                        }
                        checkConditionalExpect(callback.body);
                    }
                }
            }
        }

        ts.forEachChild(node, walk);
    }

    walk(sf);

    if (isSpec && staticTestBlockCount >= 12) {
        addWarning(
            'scalability',
            relFile,
            null,
            `Spec defines ${staticTestBlockCount} static test()/it() blocks. Check ADR-001 (Rule of Three): consider a typed Data-Driven Catalog (Single Source of Truth) + parameterized loop.`,
        );
    }
}

// Output Report
console.log('\nZero-Trust Diff Verification');
console.log(
    `Risk: ${riskLevel} | Changed Files: ${nonGeneratedFiles.length} (${codeFiles.length} code) | Churn: +${linesAdded}/-${linesDeleted}`,
);
if (planSummary) {
    console.log(`Plan Progress (${planArg}): ${planSummary}`);
}
if (riskLevel === 'HIGH_RISK') {
    console.log(`High-Risk Files (${highRiskFiles.length}): ${highRiskFiles.join(', ')}`);
    console.log('Required Gate: npm run verify && npm run test:infra');
}
console.log('─'.repeat(64));

if (warnings.length > 0) {
    console.log(`ISSUES / WARNINGS (${warnings.length}):`);
    for (const w of warnings) console.log(`  ⚠ ${w}`);
}

if (blockers.length > 0) {
    console.log(`BLOCKERS (${blockers.length}):`);
    for (const b of blockers) console.log(`  ✖ ${b}`);
    console.log('\nRESULT: FAIL');
    process.exit(1);
}

if (strictMode && warnings.length > 0) {
    console.log('\nRESULT: FAIL (--strict mode with warnings)');
    process.exit(1);
}

console.log('RESULT: PASS (0 blockers)');
process.exit(0);
