#!/usr/bin/env bash
# Conductor workspace setup — symlinks shared AI/dev context into the workspace.
#
# Invoked by conductor.json `scripts.setup` on every new Conductor workspace.
# Uses Conductor-provided env vars only (CONDUCTOR_ROOT_PATH, CONDUCTOR_WORKSPACE_PATH)
# — no hardcoded paths. No-ops cleanly outside Conductor or when no shared
# context is present (e.g. a public clone), so it never breaks setup.
set -euo pipefail

[ -n "${CONDUCTOR_ROOT_PATH:-}" ] && [ -n "${CONDUCTOR_WORKSPACE_PATH:-}" ] || {
  echo "conductor-setup: not in Conductor (CONDUCTOR_* unset) — skip"; exit 0; }

SRC="$CONDUCTOR_ROOT_PATH/.shared-context"
[ -d "$SRC" ] || { echo "conductor-setup: $SRC missing — skip"; exit 0; }

for item in docs CLAUDE.md .claude; do
  dest="$CONDUCTOR_WORKSPACE_PATH/$item"
  if [ -e "$dest" ] && [ ! -L "$dest" ]; then
    echo "conductor-setup: $dest is a real path (not a symlink) — skip (manual review)"
    continue
  fi
  ln -sfn "$SRC/$item" "$dest"
  echo "conductor-setup: linked $item -> $SRC/$item"
done
