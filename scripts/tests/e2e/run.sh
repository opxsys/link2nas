#!/usr/bin/env bash
# Browser scenarios against a throwaway Link2NAS built from the current working tree.
#
#   scripts/tests/e2e/run.sh
#
# Nothing is shared with a running instance: the image is built from a copy without
# .env, the containers live on their own internal network (no outbound access, so
# no real provider or mail server can be reached), no volume is named, and every
# account and secret is generated for this run. Everything is removed on exit.
#
# CHROMIUM_PATH=/path  use this browser instead of the Chromium pinned by Playwright
set -euo pipefail

E2E="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$E2E/../../.." && pwd)"
REDIS_IMAGE="redis@sha256:6ab0b6e7381779332f97b8ca76193e45b0756f38d4c0dcda72dbb3c32061ab99"
APP_PORT=8765

for tool in git docker node npm; do
  command -v "$tool" >/dev/null || { echo "[KO] Missing command: $tool" >&2; exit 2; }
done

(cd "$E2E" && npm ci --no-fund --no-audit >/dev/null)
[[ -n "${CHROMIUM_PATH:-}" ]] || "$E2E/node_modules/.bin/playwright-core" install chromium

random() { node -e "process.stdout.write(require('crypto').randomBytes($1).toString('$2'))"; }
ID="l2n-e2e-$(random 4 hex)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/$ID.XXXXXX")"
KEEP_LOGS=1

cleanup() {
  [[ $KEEP_LOGS -eq 0 ]] || docker logs "$ID-web" 2>&1 | sed -E 's/token=[^ &"]+/token=***/g' >"$WORK/web.log" || true
  docker rm -fv "$ID-web" "$ID-redis" "$ID-smtp" >/dev/null 2>&1 || true
  docker network rm "$ID" >/dev/null 2>&1 || true
  docker image rm "$ID" >/dev/null 2>&1 || true
  rm -rf "$WORK/src"
  if [[ $KEEP_LOGS -eq 0 ]]; then rm -rf "$WORK"; else echo "[INFO] web log kept in $WORK"; fi
}
trap cleanup EXIT

mkdir "$WORK/src"
(cd "$REPO" && git ls-files -z --cached --others --exclude-standard \
  | grep -zvE '(^|/)\.env$' | xargs -0 cp --parents -t "$WORK/src")
[[ ! -e "$WORK/src/.env" ]] || { echo "[KO] .env reached the copy" >&2; exit 2; }
echo "[INFO] building $ID"
docker build -q -t "$ID" "$WORK/src" >"$WORK/build.log" 2>&1 || { tail -20 "$WORK/build.log" >&2; exit 1; }

PORT="$(node -e 'const s=require("net").createServer().listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})')"
export BASE_URL="http://127.0.0.1:$PORT"
source "$E2E/../lib/target.sh"

docker network create --internal "$ID" >/dev/null
docker run -d --name "$ID-redis" --network "$ID" "$REDIS_IMAGE" >/dev/null
docker run -d --name "$ID-smtp" --network "$ID" "$ID" \
  python -u scripts/tests/lib/smtp_sink.py 2525 0.0.0.0 --print >/dev/null
docker run -d --name "$ID-web" --network "$ID" \
  -e FLASK_SECRET_KEY="$(random 24 hex)" \
  -e V2_SECRET_ENCRYPTION_KEY="$(random 32 base64url)=" \
  -e V2_DATABASE_BACKEND=sqlite -e V2_SQLITE_PATH=/app/data/e2e.sqlite3 \
  -e REDIS_HOST="$ID-redis" -e REDIS_URL="redis://$ID-redis:6379/0" \
  -e PUBLIC_BASE_URL="$BASE_URL" \
  "$ID" gunicorn -w 1 -b "0.0.0.0:$APP_PORT" "app:create_app()" >/dev/null
IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$ID-web")"

status=0
env -i HOME="$HOME" PATH="$PATH" CHROMIUM_PATH="${CHROMIUM_PATH:-}" \
  ${DOCKER_HOST:+DOCKER_HOST="$DOCKER_HOST"} ${XDG_RUNTIME_DIR:+XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR"} \
  BASE_URL="$BASE_URL" UPSTREAM="$IP:$APP_PORT" E2E_ID="$ID" \
  timeout 600 node "$E2E/e2e.mjs" || status=$?
[[ $status -ne 0 ]] || KEEP_LOGS=0
exit "$status"
