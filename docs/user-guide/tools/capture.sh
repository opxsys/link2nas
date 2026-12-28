#!/usr/bin/env bash
# Regenerates the screenshots of the user guide, in French and in English.
# Each scenario runs on its own fresh instance. See README.md for the prerequisites.
#
#   docs/user-guide/tools/capture.sh [scenario…]      (default: every file of shots/)
set -euo pipefail

TOOLS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$TOOLS/../../.." && pwd)"
DIST="$REPO/frontend-next/dist"
VERSION="$(node -p "require('$TOOLS/chapters.json').version")"

[[ -f "$DIST/index.html" ]] || { echo "[KO] Build the frontend first: (cd frontend-next && npm ci && npm run build)" >&2; exit 2; }
git -C "$REPO" diff --quiet "$VERSION" -- frontend-next 2>/dev/null \
  || echo "[WARN] frontend-next is not identical to $VERSION: the screenshots may not match the guide." >&2

scenarios=("$@")
if [[ ${#scenarios[@]} -eq 0 ]]; then
  for file in "$TOOLS"/shots/*.mjs; do scenarios+=("$(basename "$file" .mjs)"); done
fi

pid="" work=""
stop() {
  [[ -z "$pid" ]] || { kill -TERM "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; pid=""; }
  [[ -z "$work" ]] || { rm -rf "$work"; work=""; }
}
trap stop EXIT

for scenario in "${scenarios[@]}"; do
  # The first lines of a scenario say which instance it needs.
  header="$(head -3 "$TOOLS/shots/$scenario.mjs")"
  seed="" single=""
  [[ "$header" != *"instance:"*"seeded"* ]] || seed=1
  [[ "$header" != *"instance:"*"single-user"* ]] || single=1
  for lang in fr en; do
    work="$(mktemp -d)"
    GUIDE_SEED="$seed" GUIDE_SINGLE_USER="$single" GUIDE_LANG="$lang" APP_VERSION="$VERSION" "$TOOLS/instance.sh" "$DIST" "$work/instance.env" >"$work/instance.log" 2>&1 &
    pid=$!
    for _ in $(seq 1 120); do
      [[ -s "$work/instance.env" ]] && break
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.5
    done
    [[ -s "$work/instance.env" ]] || { cat "$work/instance.log" >&2; exit 1; }
    node "$TOOLS/capture.mjs" "$work/instance.env" "$lang" "$scenario"
    stop
  done
done
