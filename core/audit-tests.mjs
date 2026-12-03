import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

/**
 * AQA Harness Kit — Zero-Trust AST Test Auditor (`npm run audit:tests`).
 *
 * Mechanically enforces anti-cheat rules from `.agents/rules/coding-guardrails.md`
 * using the TypeScript Compiler API so agents cannot silently weaken assertions,
 * write all-optional Zod schemas, leak raw fetch() without timeouts, use hard sleeps,
 * or put raw selectors/XPath in Web specs.
 *
 * Reads optional config from `aqa-harness.config.json` at repository root.
 * Optional CLI: `node scripts/audit-tests.mjs [--changed] [targetDirOrFile...]`
 */

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '..');

function loadConfig() {
    const cfgPath = path.join(root, 'aqa-harness.config.json');
    if (fs.existsSync(cfgPath)) {
        try {
            return JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
        } catch {
            // fallback to defaults
        }
    }
    return {};
}

const config = loadConfig();
const pathsCfg = config.paths || {};
const auditCfg = config.audit || {};

const DEFAULT_SCAN_ROOTS = auditCfg.scanRoots || ['tests', 'shared', 'config', 'scripts'];
const WEB_DIR = (pathsCfg.webTestsDir || 'tests/web').replace(/\/+$/, '') + '/';
const MOBILE_DIR = (pathsCfg.mobileTestsDir || 'tests/mobile').replace(/\/+$/, '') + '/';
const E2E_DIR = (pathsCfg.e2eTestsDir || 'tests/e2e').replace(/\/+$/, '') + '/';
const HTTP_CLIENT_FILE = pathsCfg.httpClientFile || 'shared/api/httpClient.ts';
const MOBILE_SCREEN_PATTERN = auditCfg.mobileScreenPattern || '/screens/';
const BANNED_TABLE_ROW_RE = auditCfg.bannedTableRowSelectorRegex
    ? new RegExp(auditCfg.bannedTableRowSelectorRegex)
    : /\.ant-table-body\s+tbody\s+tr\b/;

const WDA_METHODS = new Set([
    'getPageSource',
    'takeScreenshot',
    'isDisplayed',
    'isExisting',
    'getLocation',
    'getSize',
    'getAttribute',
    'click',
    'waitForDisplayed',
]);

function walkTsFiles(targetPath, out = []) {
    if (!fs.existsSync(targetPath)) return out;
    const stat = fs.statSync(targetPath);
    if (stat.isFile()) {
        if (targetPath.endsWith('.ts') || targetPath.endsWith('.mjs')) {
            out.push(targetPath);
        }
        return out;
    }
    for (const entry of fs.readdirSync(targetPath, { withFileTypes: true })) {
        if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name.startsWith('.')) continue;
        walkTsFiles(path.join(targetPath, entry.name), out);
    }
    return out;
}

function getLine(sf, node) {
    return sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
}

function hasRefineAncestor(node) {
    let cur = node.parent;
    while (cur) {
        if (ts.isPropertyAccessExpression(cur) && (cur.name.text === 'refine' || cur.name.text === 'superRefine')) {
            return true;
        }
        if (ts.isVariableDeclaration(cur) || ts.isStatement(cur)) break;
        cur = cur.parent;
    }
    return false;
}

function containsCallTo(node, predicate) {
    let found = false;
    const visit = (n) => {
        if (found) return;
        if (ts.isCallExpression(n) && predicate(n)) {
            found = true;
            return;
        }
        ts.forEachChild(n, visit);
    };
    visit(node);
    return found;
}

function auditFile(filePath, violations) {
    const rel = path.relative(root, filePath).split(path.sep).join('/');
    const sourceText = fs.readFileSync(filePath, 'utf8');
    const sf = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, true);

    const isSpec = rel.endsWith('.spec.ts') || rel.endsWith('.test.ts');
    const isSchema = rel.includes('/schemas/') && rel.endsWith('.ts');
    const isMobileScreenOrE2e =
        (rel.startsWith(MOBILE_DIR) && rel.includes(MOBILE_SCREEN_PATTERN)) || rel.startsWith(E2E_DIR);
    const isWdaScope = rel.startsWith(MOBILE_DIR);
    const isHttpClient = rel === HTTP_CLIENT_FILE;

    const report = (rule, node, message) => {
        violations.push({
            rule,
            file: rel,
            line: node ? getLine(sf, node) : 1,
            message,
        });
    };

    // Rule 1: @prod_safe must never coexist with fuzzing/SQLi probes
    if (isSpec && /@prod_safe(?![a-zA-Z0-9_])/.test(sourceText)) {
        const hasMutatingBlock = /@mutating(?![a-zA-Z0-9_])/.test(sourceText);
        const fuzzTokens = [
            'SECURITY_FUZZ_PAYLOADS',
            "' OR '1'='1",
            '..%2F',
            '<script>alert(',
            ...(auditCfg.extraFuzzTokens || []),
        ];
        if (!hasMutatingBlock && fuzzTokens.some((tok) => sourceText.includes(tok))) {
            report(
                'NO_PROD_SAFE_FUZZ',
                null,
                'Spec tagged @prod_safe contains SQLi/XSS/traversal/fuzz payloads (must be @mutating).'
            );
        }
    }

    const visit = (node) => {
        // Rule 2: All-optional Zod object/looseObject schemas without .refine()
        if (isSchema && ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
            const method = node.expression.name.text;
            if ((method === 'object' || method === 'looseObject') && node.arguments.length >= 1) {
                const arg = node.arguments[0];
                if (ts.isObjectLiteralExpression(arg) && arg.properties.length > 0) {
                    const propAssignments = arg.properties.filter(ts.isPropertyAssignment);
                    const isTopLevelOptional = (expr) => {
                        const txt = expr.getText(sf).trim();
                        return /\.optional\(\)(\.nullable\(\))?$/.test(txt);
                    };
                    if (
                        propAssignments.length > 0 &&
                        propAssignments.every((p) => isTopLevelOptional(p.initializer)) &&
                        !hasRefineAncestor(node)
                    ) {
                        report(
                            'NO_ALL_OPTIONAL_ZOD',
                            node,
                            `z.${method} has 100% optional fields and no .refine() — empty {} would pass!`
                        );
                    }
                }
            }
        }

        // Rule 3: Bare .toBeLessThan(500) in specs without an exact status assertion in the same block
        if (
            isSpec &&
            ts.isCallExpression(node) &&
            ts.isPropertyAccessExpression(node.expression) &&
            node.expression.name.text === 'toBeLessThan' &&
            node.arguments.length === 1 &&
            node.arguments[0].getText(sf) === '500'
        ) {
            let block = node.parent;
            while (block && !ts.isBlock(block)) block = block.parent;
            const blockText = block ? block.getText(sf) : '';
            const hasExactStatus = /\.(toBe|toContain)\(/.test(blockText.replace(/\.toBeLessThan\(500\)/g, ''));
            if (!hasExactStatus) {
                report(
                    'NO_BARE_LT_500',
                    node,
                    'Bare .toBeLessThan(500) without exact status assertion (passes on 200 OK or 404).'
                );
            }
        }

        // Rule 4: Zero hard sleeps (`page.waitForTimeout`, `driver.pause`, `browser.pause`)
        if (
            (isSpec || rel.startsWith(WEB_DIR) || rel.startsWith(MOBILE_DIR) || rel.startsWith(E2E_DIR)) &&
            ts.isCallExpression(node) &&
            ts.isPropertyAccessExpression(node.expression)
        ) {
            const method = node.expression.name.text;
            const receiver = node.expression.expression.getText(sf);
            if (method === 'waitForTimeout' || (method === 'pause' && ['driver', 'browser'].includes(receiver))) {
                report(
                    'NO_HARD_SLEEP',
                    node,
                    `Hard sleep \`${receiver}.${method}(...)\` is forbidden — use explicit UI waits or pollUntil().`
                );
            }
        }

        // Rule 5: Bare element.isExisting() in Mobile screens / E2E
        if (
            isMobileScreenOrE2e &&
            ts.isCallExpression(node) &&
            ts.isPropertyAccessExpression(node.expression) &&
            node.expression.name.text === 'isExisting'
        ) {
            report(
                'NO_BARE_IS_EXISTING',
                node,
                'Use explicit visibility wait (isDisplayed with timeout) instead of bare .isExisting().'
            );
        }

        // Rule 6: Promise.all() calling single-threaded WDA commands
        if (
            isWdaScope &&
            ts.isCallExpression(node) &&
            ts.isPropertyAccessExpression(node.expression) &&
            node.expression.expression.getText(sf) === 'Promise' &&
            node.expression.name.text === 'all'
        ) {
            const callsWda = containsCallTo(
                node,
                (call) => ts.isPropertyAccessExpression(call.expression) && WDA_METHODS.has(call.expression.name.text)
            );
            if (callsWda) {
                report(
                    'NO_PROMISE_ALL_WDA',
                    node,
                    'Promise.all() against single-threaded WDA — execute WDA queries sequentially.'
                );
            }
        }

        // Rule 7: Raw fetch() outside HttpClient must pass AbortSignal timeout
        if (
            !isHttpClient &&
            ts.isCallExpression(node) &&
            ts.isIdentifier(node.expression) &&
            node.expression.text === 'fetch'
        ) {
            const optsArg = node.arguments[1];
            const hasSignal =
                optsArg &&
                ts.isObjectLiteralExpression(optsArg) &&
                optsArg.properties.some(
                    (p) =>
                        (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) &&
                        p.name.getText(sf) === 'signal'
                );
            if (!hasSignal) {
                report(
                    'NO_RAW_FETCH_WITHOUT_TIMEOUT',
                    node,
                    'Raw fetch() missing `signal: AbortSignal.timeout(30_000)`.'
                );
            }
        }

        // Rule 8: Zero raw XPath locators in Playwright Web tests / Page Objects
        if (
            rel.startsWith(WEB_DIR) &&
            ts.isCallExpression(node) &&
            ts.isPropertyAccessExpression(node.expression) &&
            node.expression.name.text === 'locator' &&
            node.arguments.length >= 1 &&
            ts.isStringLiteralLike(node.arguments[0])
        ) {
            const selector = node.arguments[0].text.trim();
            if (selector.startsWith('xpath=') || selector.startsWith('//')) {
                report(
                    'NO_XPATH_IN_WEB',
                    node,
                    `Raw XPath selector "${selector.slice(0, 60)}" in Web code — use Playwright semantic chaining (.filter({ has: ... }), getByRole, getByText).`
                );
            }
        }

        // Rule 9: Zero raw page.* locators directly inside Web *.spec.ts
        if (
            rel.startsWith(WEB_DIR) &&
            isSpec &&
            ts.isCallExpression(node) &&
            ts.isPropertyAccessExpression(node.expression) &&
            node.expression.expression.getText(sf) === 'page' &&
            ['locator', 'getByText', 'getByRole', 'getByPlaceholder', 'getByTestId', 'getByLabel'].includes(
                node.expression.name.text
            )
        ) {
            report(
                'NO_RAW_LOCATORS_IN_WEB_SPEC',
                node,
                `Raw \`page.${node.expression.name.text}(...)\` inside Web spec — move all selectors into the Page Object.`
            );
        }

        // Rule 10: No unscoped global table-row selectors on multi-table Web pages
        if (
            rel.startsWith(WEB_DIR) &&
            ts.isCallExpression(node) &&
            ts.isPropertyAccessExpression(node.expression) &&
            node.expression.name.text === 'locator' &&
            (node.expression.expression.getText(sf) === 'page' ||
                node.expression.expression.getText(sf) === 'this.page') &&
            node.arguments.length >= 1 &&
            ts.isStringLiteralLike(node.arguments[0]) &&
            BANNED_TABLE_ROW_RE.test(node.arguments[0].text)
        ) {
            report(
                'NO_UNSCOPED_TABLE_ROWS_IN_WEB',
                node,
                'Unscoped table row selector leaks rows across multiple tables — scope to a card/section container.'
            );
        }

        // Rule 11: No hardcoded full-year static date boundaries ('2025-01-01', '2026-12-31', etc.) in specs
        if (isSpec && ts.isStringLiteral(node) && /^20\d{2}-(01-01|12-31)$/.test(node.text)) {
            report(
                'NO_HARDCODED_YEAR_DATES',
                node,
                `Hardcoded static year boundary "${node.text}" in spec — compute date windows dynamically relative to today.`
            );
        }

        ts.forEachChild(node, visit);
    };

    visit(sf);
}

function getChangedTsFiles() {
    try {
        const status = execFileSync('git', ['status', '--porcelain=v1', '-uall'], {
            cwd: root,
            encoding: 'utf8',
            stdio: ['ignore', 'pipe', 'pipe'],
        });
        const out = [];
        for (const line of status.split(/\r?\n/)) {
            if (!line.trim()) continue;
            const code = line.slice(0, 2);
            if (code.includes('D')) continue;
            let rel = line.slice(3).trim();
            if (rel.includes(' -> ')) rel = rel.split(' -> ')[1].trim();
            if (rel.startsWith('"') && rel.endsWith('"')) rel = rel.slice(1, -1);
            if (!(rel.endsWith('.ts') || rel.endsWith('.mjs'))) continue;
            if (rel.includes('node_modules/') || rel.includes('dist/') || rel.startsWith('.')) continue;
            const full = path.join(root, rel);
            if (fs.existsSync(full) && fs.statSync(full).isFile()) {
                out.push(full);
            }
        }
        return out;
    } catch {
        return [];
    }
}

const rawArgs = process.argv.slice(2);
const changedOnly = rawArgs.includes('--changed');
const cliTargets = rawArgs.filter((a) => a !== '--changed');

let files = [];
if (changedOnly) {
    files = getChangedTsFiles();
    if (files.length === 0) {
        console.log('[audit:tests] OK — 0 changed TS/MJS files to audit.');
        process.exit(0);
    }
} else {
    const scanRoots =
        cliTargets.length > 0
            ? cliTargets.map((t) => path.resolve(process.cwd(), t))
            : DEFAULT_SCAN_ROOTS.map((d) => path.join(root, d));
    files = scanRoots.flatMap((r) => walkTsFiles(r));
}

const violations = [];

for (const file of files) {
    auditFile(file, violations);
}

if (violations.length > 0) {
    console.error(`[audit:tests] FAILED — ${violations.length} guardrail violation(s) found:\n`);
    for (const v of violations) {
        console.error(`  [${v.rule}] ${v.file}:${v.line} — ${v.message}`);
    }
    process.exit(1);
}

console.log(`[audit:tests] OK — audited ${files.length} files across 11 AST guardrail rules, zero violations.`);
