#!/usr/bin/env bash
# Creates the GitHub Release of a tag from docs/RELEASE_NOTES.md. Running it
# again does nothing: an existing release, edited by hand or not, is left alone.
#
#   PRERELEASE=true|false GITHUB_SHA=<built commit> GITHUB_REPOSITORY=owner/name \
#     scripts/ci/publish_release.sh v1.2.3
#
# Refuses when the git tag no longer names the commit that was built.
set -euo pipefail

TAG="${1:?Usage: $0 <tag>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

# Read now: the tag may have moved, or a newer one arrived, since the run began.
listed="$("$ROOT/scripts/ci/repository_tags.sh")"
decision="$(python3 "$ROOT/scripts/ci/release_meta.py" finalize \
  --ref "refs/tags/$TAG" --sha "${GITHUB_SHA:?}" <<<"$listed")"

if gh release view "$TAG" >/dev/null 2>&1; then
  echo "[OK] Release $TAG already exists"
  exit 0
fi

notes="$(mktemp)"
trap 'rm -f "$notes"' EXIT
python3 "$ROOT/scripts/ci/release_meta.py" notes "$TAG" >"$notes"

flags=()
[[ "${PRERELEASE:-false}" != true ]] || flags+=(--prerelease)
# Marked "latest release" only for the newest version, and never for a prerelease.
if [[ "${PRERELEASE:-false}" == true ]] || ! grep -qx 'latest=true' <<<"$decision"; then flags+=(--latest=false); fi

gh release create "$TAG" --verify-tag --title "$TAG" --notes-file "$notes" "${flags[@]}"
