#!/usr/bin/env bash
# The tags to give the validated image, decided at this moment, one per line.
# Reads GITHUB_REF, GITHUB_SHA, GITHUB_REPOSITORY and IMAGE.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

listed="$("$ROOT/scripts/ci/repository_tags.sh")"
published="$("$ROOT/scripts/ci/image_label.sh" "${IMAGE:?}:latest" org.opencontainers.image.version)"
python3 "$ROOT/scripts/ci/release_meta.py" finalize \
  --ref "${GITHUB_REF:?}" --sha "${GITHUB_SHA:?}" --published "$published" --image "$IMAGE" <<<"$listed" \
  | sed -n '/^tags<<EOF$/,/^EOF$/{//!p}'
