#!/usr/bin/env bash
# Creates the GitHub Release of a tag from docs/RELEASE_NOTES.md. Running it
# again does nothing: an existing release, edited by hand or not, is left alone.
#
#   PRERELEASE=true|false TAGS="<image tags>" scripts/ci/publish_release.sh v1.2.3
set -euo pipefail

TAG="${1:?Usage: $0 <tag>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if gh release view "$TAG" >/dev/null 2>&1; then
  echo "[OK] Release $TAG already exists"
  exit 0
fi

notes="$(mktemp)"
trap 'rm -f "$notes"' EXIT
python3 "$ROOT/scripts/ci/release_meta.py" notes "$TAG" >"$notes"

flags=()
[[ "${PRERELEASE:-false}" != true ]] || flags+=(--prerelease)
# Marked "latest release" only when the image takes latest, and never for a prerelease.
if [[ "${PRERELEASE:-false}" == true ]] || ! grep -q ':latest$' <<<"${TAGS:-}"; then flags+=(--latest=false); fi

gh release create "$TAG" --verify-tag --title "$TAG" --notes-file "$notes" "${flags[@]}"
