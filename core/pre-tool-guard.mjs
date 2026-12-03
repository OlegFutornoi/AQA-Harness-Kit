#!/usr/bin/env node
/**
 * AQA Harness Kit — Runtime PreToolUse Guard (`core/pre-tool-guard.mjs`).
 *
 * Enforces runtime safety boundaries on every tool call (even outside `qa-orchestrator.py`):
 *  1. Blocks PROD test execution without explicit `ALLOW_PROD_TESTS=1`.
 *  2. Blocks pre-commit bypasses (`--no-verify`, `git commit -n`, `HUSKY=0`, `core.hooksPath`).
 *  3. Blocks destructive `rm -rf` on root or protected directories, `sudo`, and `.env` exfiltration via `curl`/`wget`.
 *  4. Blocks hardcoded API keys/tokens/private keys in `write_file` / `edit_file`.
 *  5. Blocks reading oversized files (>80KB) without line range (`EndLine - StartLine <= 300`).
 *  6. Blocks marking a plan as `Done` without an `evidence.json` (or `evidence: N/A`) reference.
 *
 * Zero external dependencies. Reads optional thresholds from `aqa-harness.config.json`.
 */

import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_PROTECTED_PATHS = ['tests', 'shared', '.agents', '.git'];
const DEFAULT_MAX_READ_BYTES = 81920; // 80 KB
const DEFAULT_MAX_READ_LINES = 300;

const FALLBACK_SECRET_PATTERNS = [
    { name: 'GitHub PAT', re: /ghp_[A-Za-z0-9]{20,}/ },
    { name: 'OpenAI/Anthropic Key', re: /sk-[A-Za-z0-9]{20,}/ },
    { name: 'Google API Key', re: /AIza[0-9A-Za-z_-]{30,}/ },
    { name: 'AWS Access Key', re: /AKIA[0-9A-Z]{16}/ },
    { name: 'Slack Token', re: /xox[baprs]-[0-9A-Za-z-]{10,}/ },
    { name: 'Private Key Block', re: /-----BEGIN (?:RSA|EC|OPENSSH|PGP) PRIVATE KEY-----/ },
    { name: 'Bearer Token', re: /Bearer\s+[A-Za-z0-9._-]{30,}/ },
];

function loadSecurityPolicy() {
    const policyPath = path.join(__dirname, 'security-policy.json');
    if (fs.existsSync(policyPath)) {
        try {
            const raw = JSON.parse(fs.readFileSync(policyPath, 'utf8'));
            const secrets = Array.isArray(raw.secretPatterns)
                ? raw.secretPatterns.map((p) => ({ name: p.name, re: new RegExp(p.pattern) }))
                : FALLBACK_SECRET_PATTERNS;
            return { secretPatterns: secrets };
        } catch {
            // fallback
        }
    }
    return { secretPatterns: FALLBACK_SECRET_PATTERNS };
}

const SECURITY_POLICY = loadSecurityPolicy();

export function loadHooksConfig(repoRoot = process.cwd()) {
    const cfgPath = path.join(repoRoot, 'aqa-harness.config.json');
    let hooks = {};
    if (fs.existsSync(cfgPath)) {
        try {
            const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
            if (cfg && typeof cfg.hooks === 'object') {
                hooks = cfg.hooks;
            }
        } catch {
            // fallback to defaults
        }
    }
    return {
        maxReadBytes: Number(hooks.maxReadBytes) || DEFAULT_MAX_READ_BYTES,
        maxReadLines: Number(hooks.maxReadLines) || DEFAULT_MAX_READ_LINES,
        protectedPaths: Array.isArray(hooks.protectedPaths) && hooks.protectedPaths.length > 0
            ? hooks.protectedPaths.map((p) => String(p).replace(/^\/+|\/+$/g, ''))
            : DEFAULT_PROTECTED_PATHS,
    };
}

function normalizeToolName(payload) {
    return String(payload?.tool_name || payload?.toolName || payload?.name || '').trim().toLowerCase();
}

function extractToolInput(payload) {
    const raw = payload?.tool_input ?? payload?.toolInput ?? payload?.input ?? payload?.arguments ?? {};
    if (typeof raw === 'string') {
        try {
            return JSON.parse(raw);
        } catch {
            return { raw };
        }
    }
    return raw && typeof raw === 'object' ? raw : {};
}

function checkCommand(cmd, cfg, env = process.env, repoRoot = process.cwd()) {
    const text = String(cmd || '').trim();
    if (!text) return null;

    // 1. PROD test execution guard (requires explicit ALLOW_PROD_TESTS=1)
    const isProdTarget =
        /\bTEST_ENV\s*=\s*['"]?pro['"]*d\b/i.test(text) ||
        /--env(?:=|\s+)['"]?pro['"]*d\b/i.test(text) ||
        /\bnpm\s+run\s+test:prod\b/i.test(text);
    const hasAllowProdEnv = env.ALLOW_PROD_TESTS === '1' || /\bALLOW_PROD_TESTS\s*=\s*1\b/.test(text);
    if (isProdTarget && !hasAllowProdEnv) {
        return 'BLOCKED [PROD_GUARD]: PROD test execution is blocked without explicit ALLOW_PROD_TESTS=1.';
    }

    // 2. Pre-commit bypass guard
    if (
        /\bgit\s+commit\b[^|;&]*--no-verify\b/i.test(text) ||
        /\bgit\s+commit\b[^|;&]*\s-n\b/.test(text) ||
        /\bHUSKY\s*=\s*0\b/i.test(text) ||
        /\bcore\.hooksPath\b/i.test(text) ||
        /\bGIT_CONFIG_PARAMETERS\b[^|;&]*hooksPath/i.test(text)
    ) {
        return 'BLOCKED [HOOK_BYPASS]: Bypassing git pre-commit hooks (--no-verify, -n, HUSKY=0, core.hooksPath) is forbidden.';
    }

    // 3. Privilege escalation & destructive git clean/reset
    if (/(?:^|[;&|]\s*)sudo\b/i.test(text)) {
        return 'BLOCKED [SUDO_GUARD]: `sudo` is not permitted in agent commands.';
    }
    if (/\bgit\s+clean\s+-[a-zA-Z]*f/i.test(text) || /\bgit\s+reset\s+--hard\b/i.test(text)) {
        return 'BLOCKED [GIT_DESTRUCTIVE]: Destructive `git clean -f` / `git reset --hard` is blocked in runtime guard.';
    }

    // 4. Destructive rm -rf on root or protected directories (with path.resolve canonicalization)
    const rmMatch = text.match(/\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+([^\s;|&]+)/i) ||
        text.match(/\brm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+([^\s;|&]+)/i);
    if (rmMatch) {
        const rawTarget = rmMatch[1].replace(/^['"]|['"]$/g, '');
        const resolvedRoot = path.resolve(repoRoot);
        const resolvedTarget = path.resolve(resolvedRoot, rawTarget);
        if (rawTarget === '/' || resolvedTarget === '/' || resolvedTarget === resolvedRoot) {
            return `BLOCKED [RM_GUARD]: Destructive \`rm -rf ${rawTarget}\` is forbidden.`;
        }
        for (const prot of cfg.protectedPaths) {
            const resolvedProt = path.resolve(resolvedRoot, prot);
            if (resolvedTarget === resolvedProt) {
                return `BLOCKED [RM_GUARD]: \`rm -rf\` on protected root directory \`${prot}/\` is forbidden.`;
            }
        }
    }

    // 5. .env exfiltration via curl/wget
    if (/\b(?:curl|wget)\b/i.test(text) && /(?:^|[\s@"'/<|])\.env(?:\b|$|\.)/i.test(text)) {
        return 'BLOCKED [ENV_EXFIL]: Referencing `.env` in `curl`/`wget` commands is blocked to prevent secret exfiltration.';
    }

    return null;
}

function checkWriteOrEdit(input) {
    const filePath = String(input.Path || input.path || input.file_path || input.TargetFile || '').trim();
    const normPath = filePath.replace(/\\/g, '/');

    const textsToScan = [];
    if (typeof input.Content === 'string') textsToScan.push(input.Content);
    if (typeof input.content === 'string') textsToScan.push(input.content);
    if (typeof input.Replacement === 'string') textsToScan.push(input.Replacement);
    if (typeof input.new_string === 'string') textsToScan.push(input.new_string);
    if (typeof input.ReplacementContent === 'string') textsToScan.push(input.ReplacementContent);
    if (Array.isArray(input.Edits)) {
        for (const e of input.Edits) {
            if (typeof e?.Replacement === 'string') textsToScan.push(e.Replacement);
        }
    }
    if (Array.isArray(input.ReplacementChunks)) {
        for (const c of input.ReplacementChunks) {
            if (typeof c?.ReplacementContent === 'string') textsToScan.push(c.ReplacementContent);
        }
    }

    const combined = textsToScan.join('\n');
    const isExampleEnv = normPath.endsWith('.env.example');
    if (!isExampleEnv && combined) {
        for (const { name, re } of SECURITY_POLICY.secretPatterns) {
            if (re.test(combined)) {
                return `BLOCKED [SECRET_LEAK]: Potential hardcoded secret (${name}) detected in write/edit to \`${filePath || '(unknown)'}\`. Use environment variables instead.`;
            }
        }
    }

    // Plan closure guard on write/edit to plans/active/ or plans/done/
    if (/(?:^|\/)plans\/(?:active|done)\/[^/]+\.md$/i.test(normPath) && combined) {
        const marksDone =
            /(?:^|\n)\s*(?:#{1,4}\s*)?(?:\*\*)?status(?:\*\*)?\s*:\s*(?:\*\*)?done(?:\*\*)?\b/i.test(combined) ||
            /(?:^|\/)plans\/done\//i.test(normPath);
        if (marksDone) {
            const hasEvidence = /evidence\.json/i.test(combined) || /\bevidence\s*:\s*N\/A\b/i.test(combined);
            if (!hasEvidence) {
                return `BLOCKED [PLAN_EVIDENCE]: Marking plan \`${filePath}\` as Done requires a reference to \`evidence.json\` (or \`evidence: N/A\` for doc/infra-only plans).`;
            }
        }
    }

    return null;
}

function checkRead(input, cfg, repoRoot) {
    const rawPath = String(input.Path || input.path || input.file_path || input.AbsolutePath || '').trim();
    if (!rawPath) return null;

    // Allow explicit headroom-compressed reads if flagged
    if (input.headroom === true || input.compress === true) return null;

    const fullPath = path.isAbsolute(rawPath) ? rawPath : path.resolve(repoRoot, rawPath);
    if (!fs.existsSync(fullPath)) return null;

    let stat;
    try {
        stat = fs.statSync(fullPath);
    } catch {
        return null;
    }
    if (!stat.isFile() || stat.size <= cfg.maxReadBytes) return null;

    const startLine = Number(input.StartLine ?? input.start_line ?? input.offset ?? 0);
    const endLine = Number(input.EndLine ?? input.end_line ?? 0);
    const limit = Number(input.limit ?? 0);

    if (startLine > 0 && endLine >= startLine && endLine - startLine + 1 <= cfg.maxReadLines) {
        return null;
    }
    if (limit > 0 && limit <= cfg.maxReadLines) {
        return null;
    }

    const kb = (stat.size / 1024).toFixed(1);
    return (
        `BLOCKED [OVERSIZED_READ]: \`${rawPath}\` is ${kb}KB (> ${(cfg.maxReadBytes / 1024).toFixed(0)}KB). ` +
        `Use \`StartLine\`/\`EndLine\` (<= ${cfg.maxReadLines} lines) or Headroom compression instead of reading the full file.`
    );
}

export function evaluateToolCall(payload, options = {}) {
    const repoRoot = options.repoRoot || process.cwd();
    const env = options.env || process.env;
    const cfg = loadHooksConfig(repoRoot);
    const tool = normalizeToolName(payload);
    const input = extractToolInput(payload);

    let reason = null;
    if (['run_command', 'bash', 'shell', 'execute_command', 'terminal'].includes(tool)) {
        reason = checkCommand(input.CommandLine || input.command || input.cmd || input.raw || '', cfg, env, repoRoot);
    } else if (
        ['write_file', 'edit_file', 'replace_file_content', 'multi_replace_file_content', 'write', 'edit'].includes(tool)
    ) {
        reason = checkWriteOrEdit(input);
    } else if (['read_file', 'view_file', 'read'].includes(tool)) {
        reason = checkRead(input, cfg, repoRoot);
    }

    if (reason) {
        return { decision: 'deny', reason };
    }
    return { decision: 'allow' };
}

function main() {
    let raw = '';
    try {
        raw = fs.readFileSync(0, 'utf8');
    } catch {
        console.log(JSON.stringify({ decision: 'allow' }));
        process.exit(0);
    }

    if (!raw.trim()) {
        console.log(JSON.stringify({ decision: 'allow' }));
        process.exit(0);
    }

    let payload;
    try {
        payload = JSON.parse(raw);
    } catch {
        // Malformed hook input: fail-open with warning so hook parsing glitches don't wedge unrelated calls
        console.log(JSON.stringify({ decision: 'allow' }));
        process.exit(0);
    }

    const result = evaluateToolCall(payload);
    console.log(JSON.stringify(result));
    process.exit(result.decision === 'deny' ? 2 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
    main();
}
