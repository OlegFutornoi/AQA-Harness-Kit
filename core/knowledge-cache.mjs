#!/usr/bin/env node
/**
 * AQA Harness Kit — Self-Updating Knowledge Cache (`ui-atlas` + `api-atlas`).
 *
 * Extracts compact JSON slices (POM methods/locators, Zod DTO required fields, OpenAPI endpoints)
 * into `.agents/knowledge/` and validates freshness via BOTH TTL and source file SHA-256 hash.
 *
 * Usage:
 *   node scripts/knowledge-cache.mjs refresh [--atlas=ui|api|all]
 *   node scripts/knowledge-cache.mjs lookup <query> [--atlas=ui|api|all]
 *   node scripts/knowledge-cache.mjs invalidate [--atlas=ui|api|all] [--file=<relPath>]
 *   node scripts/knowledge-cache.mjs stats
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { pathToFileURL } from 'node:url';

let ts = null;
try {
    const mod = await import('typescript');
    ts = mod.default || mod;
} catch {
    ts = null;
}

const DEFAULT_TTL_HOURS = 24;
const DEFAULT_CACHE_DIR = '.agents/knowledge';
const DEFAULT_UI_SOURCES = ['shared/web/pages', 'tests/web/pages', 'tests/mobile/screens'];
const DEFAULT_API_SOURCES = ['shared/api'];

export function loadKnowledgeConfig(repoRoot = process.cwd()) {
    const cfgPath = path.join(repoRoot, 'aqa-harness.config.json');
    let cfg = {};
    if (fs.existsSync(cfgPath)) {
        try {
            cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
        } catch {
            // fallback
        }
    }
    const k = cfg.knowledge || {};
    const openapiCaches = (cfg.openapi?.caches || [])
        .map((c) => (typeof c === 'string' ? c : c?.path))
        .filter(Boolean);

    return {
        cacheDir: k.cacheDir || DEFAULT_CACHE_DIR,
        ttlHours: Number(k.ttlHours) || DEFAULT_TTL_HOURS,
        uiSources: Array.isArray(k.uiSources) && k.uiSources.length > 0 ? k.uiSources : DEFAULT_UI_SOURCES,
        apiSources: Array.isArray(k.apiSources) && k.apiSources.length > 0 ? k.apiSources : DEFAULT_API_SOURCES,
        openapiCaches,
    };
}

function sha256File(filePath) {
    return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

function walkFiles(dir, exts, out = []) {
    if (!fs.existsSync(dir)) return out;
    const stat = fs.statSync(dir);
    if (stat.isFile()) {
        if (exts.some((e) => dir.endsWith(e))) out.push(dir);
        return out;
    }
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.name === 'node_modules' || entry.name === 'dist' || entry.name.startsWith('.')) continue;
        walkFiles(path.join(dir, entry.name), exts, out);
    }
    return out;
}

function extractUiSymbolsAst(content, filePath) {
    const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true);
    const classes = [];
    const methods = [];
    const locators = [];

    const lineOf = (node) => sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;

    const visit = (node) => {
        if (ts.isClassDeclaration(node) && node.name) {
            classes.push({ name: node.name.text, line: lineOf(node) });
        } else if (ts.isMethodDeclaration(node) && node.name) {
            const name = node.name.getText(sf);
            const params = node.parameters.map((p) => p.getText(sf)).join(', ');
            const returnType = node.type ? node.type.getText(sf) : '';
            methods.push({ name, params, returnType, line: lineOf(node) });
        } else if (ts.isPropertyDeclaration(node) && node.initializer) {
            const initText = node.initializer.getText(sf);
            const m = initText.match(/(?:this\.page|page)\.(getBy[A-Za-z]+|locator)\(([^)]+)\)/);
            if (m) {
                locators.push({
                    name: node.name.getText(sf),
                    kind: m[1],
                    selector: m[2].trim().slice(0, 120),
                    line: lineOf(node),
                });
            }
        } else if (ts.isGetAccessorDeclaration(node) && node.body) {
            const bodyText = node.body.getText(sf);
            const m = bodyText.match(/(?:this\.page|page)\.(getBy[A-Za-z]+|locator)\(([^)]+)\)/);
            if (m) {
                locators.push({
                    name: node.name.getText(sf),
                    kind: m[1],
                    selector: m[2].trim().slice(0, 120),
                    line: lineOf(node),
                });
            }
        }
        ts.forEachChild(node, visit);
    };
    visit(sf);
    return { parser: 'ts-ast', classes, methods, locators };
}

function extractUiSymbols(content, filePath = 'file.ts') {
    if (ts) {
        try {
            return extractUiSymbolsAst(content, filePath);
        } catch {
            // fallback to regex
        }
    }
    const lines = content.split(/\r?\n/);
    const classes = [];
    const methods = [];
    const locators = [];

    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const lineNo = i + 1;

        const clsMatch = line.match(/\bclass\s+([A-Za-z0-9_]+)/);
        if (clsMatch) {
            classes.push({ name: clsMatch[1], line: lineNo });
        }

        const methodMatch = line.match(
            /^\s*(?:public\s+|private\s+|protected\s+)?(?:async\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?::\s*([^{;]+))?\s*\{/
        );
        if (methodMatch && !['if', 'for', 'while', 'switch', 'catch', 'constructor'].includes(methodMatch[1])) {
            methods.push({
                name: methodMatch[1],
                params: methodMatch[2].trim(),
                returnType: (methodMatch[3] || '').trim(),
                line: lineNo,
            });
        }

        const locMatch = line.match(
            /(?:readonly\s+|get\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(\)\s*\{[^}]*return\s+|=)\s*(?:this\.page|page)\.(getBy[A-Za-z]+|locator)\(([^)]+)\)/
        );
        if (locMatch) {
            locators.push({
                name: locMatch[1],
                kind: locMatch[2],
                selector: locMatch[3].trim().slice(0, 120),
                line: lineNo,
            });
        }
    }

    return { parser: 'regex', classes, methods, locators };
}

function extractApiSymbolsAst(content, filePath) {
    const sf = ts.createSourceFile(filePath, content, ts.ScriptTarget.Latest, true);
    const schemas = [];
    const methods = [];
    const lineOf = (node) => sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;

    const visit = (node) => {
        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
            const initText = node.initializer.getText(sf);
            if (initText.includes('z.object(')) {
                const requiredFields = [];
                const optionalFields = [];
                const findObj = (n) => {
                    if (ts.isObjectLiteralExpression(n)) {
                        for (const prop of n.properties) {
                            if (ts.isPropertyAssignment(prop)) {
                                const fname = prop.name.getText(sf).replace(/^['"]|['"]$/g, '');
                                const fval = prop.initializer.getText(sf);
                                if (/\.optional\(|\.nullish\(/.test(fval)) optionalFields.push(fname);
                                else requiredFields.push(fname);
                            }
                        }
                        return;
                    }
                    ts.forEachChild(n, findObj);
                };
                findObj(node.initializer);
                schemas.push({ name: node.name.text, line: lineOf(node), requiredFields, optionalFields });
            }
        } else if ((ts.isMethodDeclaration(node) || ts.isFunctionDeclaration(node)) && node.name) {
            const name = node.name.getText(sf);
            const params = node.parameters.map((p) => p.getText(sf)).join(', ');
            const returnType = node.type ? node.type.getText(sf) : '';
            methods.push({ name, params, returnType, line: lineOf(node) });
        }
        ts.forEachChild(node, visit);
    };
    visit(sf);
    return { kind: 'ts', parser: 'ts-ast', schemas, methods };
}

function extractApiSymbols(content, filePath) {
    if (filePath.endsWith('.json')) {
        try {
            const spec = JSON.parse(content);
            const paths = Object.entries(spec.paths || {}).slice(0, 150).map(([p, ops]) => ({
                path: p,
                methods: Object.keys(ops || {}).filter((m) =>
                    ['get', 'post', 'put', 'patch', 'delete'].includes(m.toLowerCase())
                ),
            }));
            const schemas = Object.keys(spec.components?.schemas || {}).slice(0, 100);
            return { kind: 'openapi', endpoints: paths, schemas };
        } catch {
            return { kind: 'json', endpoints: [], schemas: [] };
        }
    }

    if (ts) {
        try {
            return extractApiSymbolsAst(content, filePath);
        } catch {
            // fallback to regex
        }
    }

    const lines = content.split(/\r?\n/);
    const schemas = [];
    const methods = [];

    for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const lineNo = i + 1;

        const zodMatch = line.match(/\bexport\s+const\s+([A-Za-z0-9_]+)\s*=\s*z\.object\(/);
        if (zodMatch) {
            const requiredFields = [];
            const optionalFields = [];
            for (let j = i + 1; j < Math.min(lines.length, i + 60); j++) {
                const sub = lines[j];
                if (/^\s*\}\)/.test(sub)) break;
                const fieldMatch = sub.match(/^\s*([A-Za-z0-9_]+)\s*:\s*z\.(.+?)(?:,|$)/);
                if (fieldMatch) {
                    if (/\.optional\(|\.nullish\(/.test(fieldMatch[2])) {
                        optionalFields.push(fieldMatch[1]);
                    } else {
                        requiredFields.push(fieldMatch[1]);
                    }
                }
            }
            schemas.push({ name: zodMatch[1], line: lineNo, requiredFields, optionalFields });
        }

        const fnMatch = line.match(
            /^\s*(?:export\s+)?(?:async\s+)?(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?::\s*([^{;]+))?\s*\{/
        );
        if (fnMatch && !['if', 'for', 'while', 'switch', 'catch', 'constructor'].includes(fnMatch[1])) {
            methods.push({
                name: fnMatch[1],
                params: fnMatch[2].trim(),
                returnType: (fnMatch[3] || '').trim(),
                line: lineNo,
            });
        }
    }

    return { kind: 'ts', schemas, methods };
}

function ensureCacheGitignore(cacheDirAbs) {
    fs.mkdirSync(cacheDirAbs, { recursive: true });
    const giPath = path.join(cacheDirAbs, '.gitignore');
    if (!fs.existsSync(giPath)) {
        fs.writeFileSync(giPath, '*.json\n', 'utf8');
    }
}

function readAtlas(cacheDirAbs, name) {
    const p = path.join(cacheDirAbs, `${name}-atlas.json`);
    if (!fs.existsSync(p)) {
        return { schemaVersion: 1, atlas: name, updatedAt: null, entries: {} };
    }
    try {
        return JSON.parse(fs.readFileSync(p, 'utf8'));
    } catch {
        return { schemaVersion: 1, atlas: name, updatedAt: null, entries: {} };
    }
}

function writeAtlas(cacheDirAbs, name, data) {
    ensureCacheGitignore(cacheDirAbs);
    const p = path.join(cacheDirAbs, `${name}-atlas.json`);
    data.updatedAt = new Date().toISOString();
    fs.writeFileSync(p, JSON.stringify(data, null, 2) + '\n', 'utf8');
    return p;
}

export function isEntryFresh(entry, repoRoot, ttlHours) {
    if (!entry || entry.invalidated) return { fresh: false, reason: 'INVALIDATED' };
    const full = path.join(repoRoot, entry.file);
    if (!fs.existsSync(full)) return { fresh: false, reason: 'MISSING_SOURCE' };
    const ageHours = (Date.now() - Number(entry.updatedAtMs || 0)) / 3600_000;
    if (ageHours > ttlHours) return { fresh: false, reason: 'TTL_EXPIRED' };
    const currentHash = sha256File(full);
    if (currentHash !== entry.sha256) return { fresh: false, reason: 'HASH_MISMATCH' };
    return { fresh: true, reason: 'FRESH' };
}

export function refreshCache(repoRoot = process.cwd(), atlas = 'all') {
    const cfg = loadKnowledgeConfig(repoRoot);
    const cacheDirAbs = path.join(repoRoot, cfg.cacheDir);
    const results = {};

    if (atlas === 'all' || atlas === 'ui') {
        const uiFiles = cfg.uiSources.flatMap((src) => walkFiles(path.join(repoRoot, src), ['.ts', '.js']));
        const entries = {};
        for (const full of uiFiles) {
            const rel = path.relative(repoRoot, full).split(path.sep).join('/');
            const content = fs.readFileSync(full, 'utf8');
            entries[rel] = {
                file: rel,
                sha256: sha256File(full),
                updatedAtMs: Date.now(),
                invalidated: false,
                symbols: extractUiSymbols(content, full),
            };
        }
        writeAtlas(cacheDirAbs, 'ui', { schemaVersion: 1, atlas: 'ui', entries });
        results.ui = Object.keys(entries).length;
    }

    if (atlas === 'all' || atlas === 'api') {
        const apiRoots = [...cfg.apiSources, ...cfg.openapiCaches];
        const apiFiles = apiRoots.flatMap((src) => walkFiles(path.join(repoRoot, src), ['.ts', '.js', '.json']));
        const entries = {};
        for (const full of apiFiles) {
            const rel = path.relative(repoRoot, full).split(path.sep).join('/');
            const content = fs.readFileSync(full, 'utf8');
            entries[rel] = {
                file: rel,
                sha256: sha256File(full),
                updatedAtMs: Date.now(),
                invalidated: false,
                symbols: extractApiSymbols(content, full),
            };
        }
        writeAtlas(cacheDirAbs, 'api', { schemaVersion: 1, atlas: 'api', entries });
        results.api = Object.keys(entries).length;
    }

    return results;
}

export function invalidateCache(repoRoot = process.cwd(), { atlas = 'all', file = '' } = {}) {
    const cfg = loadKnowledgeConfig(repoRoot);
    const cacheDirAbs = path.join(repoRoot, cfg.cacheDir);
    const targets = atlas === 'all' ? ['ui', 'api'] : [atlas];
    let invalidatedCount = 0;

    for (const name of targets) {
        const data = readAtlas(cacheDirAbs, name);
        for (const [rel, entry] of Object.entries(data.entries || {})) {
            if (!file || rel === file || rel.endsWith(file)) {
                entry.invalidated = true;
                invalidatedCount++;
            }
        }
        writeAtlas(cacheDirAbs, name, data);
    }

    return { invalidatedCount, atlas, file: file || null };
}

export function lookupCache(repoRoot = process.cwd(), query = '', { atlas = 'all' } = {}) {
    const cfg = loadKnowledgeConfig(repoRoot);
    const cacheDirAbs = path.join(repoRoot, cfg.cacheDir);
    const targets = atlas === 'all' ? ['ui', 'api'] : [atlas];
    const q = String(query || '').trim().toLowerCase();
    const matches = [];

    for (const name of targets) {
        const data = readAtlas(cacheDirAbs, name);
        for (const entry of Object.values(data.entries || {})) {
            const serialized = JSON.stringify(entry.symbols || {}).toLowerCase();
            if (!q || entry.file.toLowerCase().includes(q) || serialized.includes(q)) {
                const status = isEntryFresh(entry, repoRoot, cfg.ttlHours);
                matches.push({
                    atlas: name,
                    file: entry.file,
                    status: status.fresh ? 'FRESH' : 'STALE',
                    reason: status.reason,
                    symbols: entry.symbols,
                });
            }
        }
    }

    return { query, count: matches.length, matches };
}

export function getCacheStats(repoRoot = process.cwd()) {
    const cfg = loadKnowledgeConfig(repoRoot);
    const cacheDirAbs = path.join(repoRoot, cfg.cacheDir);
    const stats = {};

    for (const name of ['ui', 'api']) {
        const data = readAtlas(cacheDirAbs, name);
        const entries = Object.values(data.entries || {});
        let fresh = 0;
        let stale = 0;
        for (const e of entries) {
            if (isEntryFresh(e, repoRoot, cfg.ttlHours).fresh) fresh++;
            else stale++;
        }
        stats[name] = {
            updatedAt: data.updatedAt,
            total: entries.length,
            fresh,
            stale,
        };
    }

    return stats;
}

function main() {
    const args = process.argv.slice(2);
    const cmd = args[0] || 'stats';
    const atlasArg = (args.find((a) => a.startsWith('--atlas=')) || '--atlas=all').split('=')[1];
    const fileArg = (args.find((a) => a.startsWith('--file=')) || '').split('=')[1] || '';

    if (cmd === 'refresh') {
        const res = refreshCache(process.cwd(), atlasArg);
        console.log(JSON.stringify({ ok: true, refreshed: res }, null, 2));
    } else if (cmd === 'invalidate') {
        const res = invalidateCache(process.cwd(), { atlas: atlasArg, file: fileArg });
        console.log(JSON.stringify({ ok: true, ...res }, null, 2));
    } else if (cmd === 'lookup') {
        const query = args.slice(1).find((a) => !a.startsWith('--')) || '';
        const res = lookupCache(process.cwd(), query, { atlas: atlasArg });
        console.log(JSON.stringify(res, null, 2));
    } else if (cmd === 'stats') {
        const res = getCacheStats(process.cwd());
        console.log(JSON.stringify(res, null, 2));
    } else {
        console.error(`Unknown command: ${cmd}. Expected refresh | lookup | invalidate | stats`);
        process.exit(1);
    }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
    main();
}
