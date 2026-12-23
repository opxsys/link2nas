#!/usr/bin/env bash
# Gives an already pushed image its tags (read on stdin, one per line), then
# checks that each of them serves that very image.
#
#   scripts/ci/promote_image.sh <image@sha256:...> <<<"$TAGS"
set -euo pipefail

SOURCE="${1:?Usage: $0 <image@digest>}"
DIGEST="${SOURCE##*@}"
[[ "$DIGEST" == sha256:* ]] || { echo "[KO] Not a digest reference: $SOURCE" >&2; exit 2; }

tags=()
while read -r tag; do [[ -z "$tag" ]] || tags+=("$tag"); done
[[ ${#tags[@]} -gt 0 ]] || { echo "[KO] No tag to give" >&2; exit 2; }

args=()
for tag in "${tags[@]}"; do args+=(-t "$tag"); done
docker buildx imagetools create "${args[@]}" "$SOURCE"

for tag in "${tags[@]}"; do
  got="$(docker buildx imagetools inspect "$tag" --format '{{println .Manifest.Digest}}' | head -1)"
  [[ "$got" == "$DIGEST" ]] || { echo "[KO] $tag is $got, not $DIGEST" >&2; exit 1; }
  echo "[OK] $tag"
done
