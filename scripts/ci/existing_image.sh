#!/usr/bin/env bash
# Prints digest=<...> when the image tag already serves the given commit, and
# nothing when the tag does not exist. Any other case stops the publication: a
# version tag is never replaced by another commit's image.
#
#   scripts/ci/existing_image.sh <image:version> <commit>
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
REF="${1:?}" COMMIT="${2:?}"

revision="$("$ROOT/scripts/ci/image_label.sh" "$REF" org.opencontainers.image.revision)"
[[ -n "$revision" ]] || exit 0
[[ "$revision" == "$COMMIT" ]] || {
  echo "[KO] $REF was built from $revision, not $COMMIT. Delete that version in GHCR to replace it." >&2
  exit 1
}
echo "digest=$(docker buildx imagetools inspect "$REF" --format '{{println .Manifest.Digest}}' | head -1)"
