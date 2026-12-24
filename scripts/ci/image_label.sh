#!/usr/bin/env bash
# One label of a published image; empty when the tag does not exist. A registry
# that cannot be read is an error, never "does not exist".
#
#   scripts/ci/image_label.sh <image:tag> <label>
set -euo pipefail
REF="${1:?}" LABEL="${2:?}"

if ! config="$(docker buildx imagetools inspect "$REF" --format '{{json .Image.Config}}' 2>&1)"; then
  grep -qiE 'not found$' <<<"$config" && exit 0
  echo "[KO] Cannot read $REF: $config" >&2
  exit 1
fi
jq -r --arg label "$LABEL" '.Labels[$label] // empty' <<<"$config"
