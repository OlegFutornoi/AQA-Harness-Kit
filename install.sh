#!/usr/bin/env bash
set -euo pipefail

# AQA Harness Kit — Non-Destructive Installer
#
# Usage:
#   ./install.sh <target-repo-dir> [--update-core] [--force] [--dry-run]
#
# Modes:
#   default       : Installs core scripts, skills, blueprint, and templates without overwriting
#                   any existing files. Conflicting files are staged into `.agents/.kit-incoming/`
#                   so the `adopt-aqa-harness` skill can perform a safe 3-way merge.
#   --update-core : Updates ONLY the harness engine in `scripts/` (never touches `.agents/` or config).
#   --force       : Overwrites existing files directly (use only on fresh greenfield repos).
#   --dry-run     : Prints planned actions without writing anything.

KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_DIR=""
UPDATE_CORE=0
FORCE=0
DRY_RUN=0

for arg in "$@"; do
  case "$arg" in
    --update-core) UPDATE_CORE=1 ;;
    --force) FORCE=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help)
      sed -n '3,16p' "$0"
      exit 0
      ;;
    *)
      if [[ -z "$TARGET_DIR" ]]; then
        TARGET_DIR="$arg"
      else
        echo "[aqa-harness-kit] Unknown argument: $arg" >&2
        exit 1
      fi
      ;;
  esac
done

if [[ -z "$TARGET_DIR" ]]; then
  echo "Usage: $0 <target-repo-dir> [--update-core] [--force] [--dry-run]" >&2
  exit 1
fi

mkdir -p "$TARGET_DIR"
TARGET_DIR="$(cd "$TARGET_DIR" && pwd)"
INCOMING_DIR="$TARGET_DIR/.agents/.kit-incoming"

ADDED=0
UPDATED=0
STAGED=0

copy_file() {
  local src="$1"
  local rel_dst="$2"
  local always_update="${3:-0}"
  local dst="$TARGET_DIR/$rel_dst"

  if [[ -f "$dst" ]]; then
    if [[ "$FORCE" -eq 1 || "$always_update" -eq 1 ]]; then
      if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "  [UPDATE] $rel_dst"
      else
        mkdir -p "$(dirname "$dst")"
        cp "$src" "$dst"
      fi
      UPDATED=$((UPDATED + 1))
    else
      if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "  [SKIP -> incoming] $rel_dst"
      else
        mkdir -p "$(dirname "$INCOMING_DIR/$rel_dst")"
        cp "$src" "$INCOMING_DIR/$rel_dst"
      fi
      STAGED=$((STAGED + 1))
    fi
  else
    if [[ "$DRY_RUN" -eq 1 ]]; then
      echo "  [ADD] $rel_dst"
    else
      mkdir -p "$(dirname "$dst")"
      cp "$src" "$dst"
    fi
    ADDED=$((ADDED + 1))
  fi
}

echo "[aqa-harness-kit] Target: $TARGET_DIR (update_core=$UPDATE_CORE, force=$FORCE, dry_run=$DRY_RUN)"

# 1. Core engine scripts -> scripts/
for f in "$KIT_DIR"/core/*; do
  [[ -f "$f" ]] || continue
  base="$(basename "$f")"
  copy_file "$f" "scripts/$base" "$UPDATE_CORE"
done

if [[ "$UPDATE_CORE" -eq 1 ]]; then
  echo "[aqa-harness-kit] Core engine update complete: added=$ADDED updated=$UPDATED skipped=$STAGED"
  exit 0
fi

# 2. Blueprint, starter config & golden eval example
copy_file "$KIT_DIR/AQA_BLUEPRINT.md" "AQA_BLUEPRINT.md"
copy_file "$KIT_DIR/aqa-harness.config.example.json" "aqa-harness.config.example.json"
if [[ -f "$KIT_DIR/evals/golden-tasks.example.json" ]]; then
  copy_file "$KIT_DIR/evals/golden-tasks.example.json" "evals/golden-tasks.example.json"
fi

# 3. Skills -> .agents/skills/
while IFS= read -r -d '' file; do
  rel="${file#"$KIT_DIR"/skills/}"
  copy_file "$file" ".agents/skills/$rel"
done < <(find "$KIT_DIR/skills" -type f -print0)

# 4. Templates -> stage directly if missing, or into .agents/.kit-incoming/ if existing
copy_file "$KIT_DIR/templates/mcp_config.json" ".agents/mcp_config.json"
if [[ -f "$KIT_DIR/templates/hooks.json" ]]; then
  copy_file "$KIT_DIR/templates/hooks.json" ".agents/hooks.json"
fi

while IFS= read -r -d '' file; do
  rel="${file#"$KIT_DIR"/templates/rules/}"
  copy_file "$file" ".agents/rules/$rel"
done < <(find "$KIT_DIR/templates/rules" -type f -print0)

while IFS= read -r -d '' file; do
  rel="${file#"$KIT_DIR"/templates/agents/}"
  copy_file "$file" ".agents/agents/$rel"
done < <(find "$KIT_DIR/templates/agents" -type f -print0)

# Keep toolchain, AGENTS.md.tmpl, Dockerfile.gate, and CI templates available under .agents/.kit-incoming/templates/
if [[ "$DRY_RUN" -eq 0 ]]; then
  mkdir -p "$INCOMING_DIR/templates"
  cp "$KIT_DIR/templates/AGENTS.md.tmpl" "$INCOMING_DIR/templates/AGENTS.md.tmpl"
  cp "$KIT_DIR/templates/Dockerfile.gate" "$INCOMING_DIR/templates/Dockerfile.gate"
  cp -R "$KIT_DIR/templates/toolchain" "$INCOMING_DIR/templates/"
  cp -R "$KIT_DIR/templates/ci" "$INCOMING_DIR/templates/"
fi

echo ""
echo "[aqa-harness-kit] Done: added=$ADDED updated=$UPDATED staged_for_merge=$STAGED"
if [[ "$STAGED" -gt 0 ]]; then
  echo "[aqa-harness-kit] Existing files were preserved. Reference kit versions are in .agents/.kit-incoming/."
fi
echo "[aqa-harness-kit] Next step: open your AI agent and paste a prompt from BOOTSTRAP_PROMPT.md (uses the adopt-aqa-harness skill)."
