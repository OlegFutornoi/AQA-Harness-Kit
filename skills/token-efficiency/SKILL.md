---
name: token-efficiency
description: Token-reduction and context-compression discipline when navigating codebases, inspecting logs, or running verbose test suites.
---

# Token Efficiency & Context Compression

1. **Read maps before scanning:** Check `aqa-harness.config.json` and project docs/maps before globbing entire directories.
2. **Wrap noisy commands:** Use `node scripts/compact-run.mjs -- <cmd>` for verbose test runs so only failure summaries enter context.
3. **Compress large payloads:** Use `headroom` MCP (`headroom_compress`) for large JSON responses, OpenAPI specs, or logs.
4. **Targeted reads:** Use `StartLine`/`EndLine` when reading large files instead of dumping thousands of lines.
5. **Strict chat brevity:** Write detailed plans, tables, and checklists into `plans/active/*.md`; keep chat replies concise.
