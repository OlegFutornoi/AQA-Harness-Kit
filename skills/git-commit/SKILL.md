---
name: git-commit
description: Run pre-commit quality and security gates (secret scan, format, lint, typecheck, AST test audit), generate a Conventional Commit message, and commit cleanly via Husky.
---

# Git Commit (Zero-Trust Quality Gate)

1. **Inspect Changes:** Run `git status` and `git diff --stat`. Never commit `.env*`, `logs/`, `dumps/`, `allure-results/`, or `test-results/`.
2. **Secret Scan:** Verify staged diff contains zero API keys, JWTs, passwords, or private tokens.
3. **Run Quality Gate:** Execute `npm run verify` (formatting, ESLint, TypeScript `typecheck`, `audit:tests`). Never bypass Husky with `--no-verify`.
4. **Conventional Commit:** Write a concise message (`feat(scope): ...`, `fix(scope): ...`, `test(scope): ...`, `chore(scope): ...`) and commit.
5. **Push Policy:** Only run `git push` when the user explicitly requests it.
