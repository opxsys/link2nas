#!/usr/bin/env bash
# Rehearses the publication of the Docker workflow against a throwaway registry
# on this machine: candidate by digest, smoke test, tags, OCI metadata.
# Nothing is sent to GHCR and no git tag is created: Docker runs with an empty
# configuration (no registry login), and every tag is checked to be local.
#
#   scripts/tests/run_publish_test.sh [tag name to rehearse]
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TAG="${1:-v3.7.0-beta.10}"
ID="l2n-pub-$$"
WORK="$(mktemp -d "${TMPDIR:-/var/tmp}/$ID.XXXXXX")"
# No stored login can be used, whatever this machine is signed in to.
export DOCKER_CONFIG="$WORK/docker-config"
mkdir "$DOCKER_CONFIG"
cleanup() {
  docker rm -fv "$ID-registry" >/dev/null 2>&1 || true
  docker buildx rm "$ID" >/dev/null 2>&1 || true
  [[ -z "${IMAGE:-}" ]] || docker images --digests --format '{{.Repository}}@{{.Digest}}' | grep "^$IMAGE@sha256:" \
    | xargs -r docker rmi >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
docker run -d --name "$ID-registry" -p "127.0.0.1:$PORT:5000" registry:2 >/dev/null
IMAGE="localhost:$PORT/link2nas"
docker buildx create --name "$ID" --driver docker-container --driver-opt network=host >/dev/null

cd "$REPO"
SHA="$(git rev-parse HEAD)"
# The same plan as the workflow, with the tag to rehearse counted among the tags.
python3 - "$TAG" "$SHA" "$IMAGE" "$WORK" <<'PY'
import subprocess, sys
sys.path.insert(0, "scripts/ci")
import release_meta
tag, sha, image, work = sys.argv[1:]
tags = subprocess.run(["git", "tag", "--list", "v*"], check=True, capture_output=True, text=True).stdout.split()
plan = release_meta.plan(f"refs/tags/{tag}", sha, tags + [tag], "2026-01-01T00:00:00+00:00")
for key in ("tags", "labels", "annotations"):
    with open(f"{work}/{key}", "w") as handle:
        handle.write("".join(line.replace(release_meta.IMAGE, image) + "\n" for line in plan[key]))
release_meta.notes(tag, open(release_meta.NOTES).read()) if "--notes" in sys.argv else None
PY

args=()
while read -r line; do args+=(--label "$line"); done <"$WORK/labels"
while read -r line; do args+=(--annotation "$line"); done <"$WORK/annotations"
echo "[INFO] build and push by digest"
docker buildx build --builder "$ID" --platform linux/amd64 --provenance mode=max "${args[@]}" \
  --build-arg APP_VERSION="$TAG" --metadata-file "$WORK/build.json" \
  --output "type=image,name=$IMAGE,push-by-digest=true,name-canonical=true,push=true" . >"$WORK/build.log" 2>&1 \
  || { tail -30 "$WORK/build.log"; exit 1; }
DIGEST="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$WORK/build.json")"

[[ -z "$(curl -sf "http://127.0.0.1:$PORT/v2/link2nas/tags/list" | jq -r '.tags[]?' 2>/dev/null)" ]] \
  || { echo "[KO] a tag exists before validation" >&2; exit 1; }
echo "[OK] candidate pushed without any tag: $DIGEST"

docker pull -q "$IMAGE@$DIGEST" >/dev/null
scripts/ci/smoke_image.sh "$IMAGE@$DIGEST" sqlite >"$WORK/smoke.log" 2>&1 || { tail -30 "$WORK/smoke.log"; exit 1; }
echo "[OK] candidate passed the smoke test"

# The workflow's own steps, with the repository's tags given by a stand-in for gh.
mkdir "$WORK/bin"
cat >"$WORK/bin/gh" <<'GH'
#!/usr/bin/env bash
cat "$TAG_LIST"
GH
chmod +x "$WORK/bin/gh"
export PATH="$WORK/bin:$PATH" TAG_LIST="$WORK/taglist" IMAGE GITHUB_REPOSITORY=rehearsal/link2nas
export GITHUB_SHA="$SHA" GITHUB_REF="refs/tags/$TAG"
{ git tag --list 'v*' | grep -vx "$TAG" | while read -r t; do echo "$t $(git rev-list -n1 "$t")"; done
  echo "$TAG $SHA"; } >"$TAG_LIST"

# Assigned first: inside [[ ]], the failure of a command would go unnoticed.
existing="$(scripts/ci/existing_image.sh "$IMAGE:$TAG" "$SHA")"
[[ -z "$existing" ]] || { echo "[KO] $TAG is already there" >&2; exit 1; }
final="$(scripts/ci/final_tags.sh)"
if grep -v "^localhost:$PORT/link2nas:" <<<"$final"; then echo "[KO] a tag is not local" >&2; exit 1; fi
scripts/ci/promote_image.sh "$IMAGE@$DIGEST" <<<"$final"

echo "--- the same publication run again"
[[ "$(scripts/ci/existing_image.sh "$IMAGE:$TAG" "$SHA")" == "digest=$DIGEST" ]] \
  || { echo "[KO] the published image is not reused" >&2; exit 1; }
scripts/ci/final_tags.sh | scripts/ci/promote_image.sh "$IMAGE@$DIGEST"
if scripts/ci/existing_image.sh "$IMAGE:$TAG" 0000000000000000000000000000000000000000 2>/dev/null; then
  echo "[KO] another commit could replace $TAG" >&2; exit 1
fi
echo "[OK] a version tag is reused for its commit and refused for another"

echo "--- an older version published after it"
echo "v0.0.1 $SHA" >>"$TAG_LIST"
older="$(GITHUB_REF=refs/tags/v0.0.1 scripts/ci/final_tags.sh)"
grep -q ':latest$' <<<"$older" && { echo "[KO] an older version would take latest" >&2; exit 1; }
echo "[OK] an older version does not take latest"

echo "--- a newer version published, then the first publication run once more"
NEXT=v99.0.0
docker buildx build --builder "$ID" --platform linux/amd64 --label org.opencontainers.image.version="$NEXT" \
  --label org.opencontainers.image.revision="$SHA" --build-arg APP_VERSION="$NEXT" --metadata-file "$WORK/next.json" \
  --output "type=image,name=$IMAGE,push-by-digest=true,name-canonical=true,push=true" . >"$WORK/next.log" 2>&1 \
  || { tail -30 "$WORK/next.log"; exit 1; }
NEXT_DIGEST="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["containerimage.digest"])' "$WORK/next.json")"
digest_of() { docker buildx imagetools inspect "$IMAGE:$1" --format '{{println .Manifest.Digest}}' | head -1; }
sed -i '/^v0\.0\.1 /d' "$TAG_LIST"
echo "$NEXT $SHA" >>"$TAG_LIST"
GITHUB_REF="refs/tags/$NEXT" scripts/ci/final_tags.sh | scripts/ci/promote_image.sh "$IMAGE@$NEXT_DIGEST"
newest="$(digest_of latest)"
scripts/ci/final_tags.sh | scripts/ci/promote_image.sh "$IMAGE@$DIGEST"
[[ "$(digest_of latest)" == "$newest" && "$(digest_of "$TAG")" != "$newest" ]] \
  || { echo "[KO] the older publication moved latest" >&2; exit 1; }
echo "[OK] latest stays on $NEXT when $TAG is published again"

echo "--- docker buildx imagetools inspect (index)"
docker buildx imagetools inspect --raw "$IMAGE:$TAG" >"$WORK/index.json"
jq '{mediaType, annotations, manifests: [.manifests[] | {platform: (.platform.os + "/" + .platform.architecture), annotations}]}' "$WORK/index.json"
MANIFEST="$(jq -r '.manifests[] | select(.platform.os == "linux") | .digest' "$WORK/index.json")"
echo "--- image manifest"
docker buildx imagetools inspect --raw "$IMAGE@$MANIFEST" | jq '.annotations'
echo "--- image labels"
docker buildx imagetools inspect "$IMAGE:$TAG" --format '{{json .Image.Config.Labels}}' | jq .

python3 - "$WORK" "$IMAGE@$MANIFEST" "$TAG" "$SHA" <<'PY'
import json, subprocess, sys
work, manifest, tag, sha = sys.argv[1:]
index = json.load(open(f"{work}/index.json"))
image = json.loads(subprocess.check_output(["docker", "buildx", "imagetools", "inspect", "--raw", manifest]))
wanted = dict(line.rstrip("\n").split("=", 1) for line in open(f"{work}/labels"))
for where, found in (("index", index["annotations"]), ("manifest", image["annotations"])):
    missing = {k: v for k, v in wanted.items() if found.get(k) != v}
    assert not missing, f"{where}: {missing}"
assert wanted["org.opencontainers.image.revision"] == sha
assert wanted["org.opencontainers.image.description"].strip()
platforms = [m["platform"]["architecture"] for m in index["manifests"] if m["platform"]["os"] == "linux"]
assert platforms == ["amd64"], platforms
print(f"[OK] metadata of {tag} on the index and the manifest, linux/amd64 only")
PY
