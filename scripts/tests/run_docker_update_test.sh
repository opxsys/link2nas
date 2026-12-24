#!/usr/bin/env bash
# Updates real images under an open browser: <old ref> -> working tree -> a next build,
# and back; then Nginx with compression in front. Needs Docker and Playwright.
#
#   scripts/tests/run_docker_update_test.sh [old ref]     (default v3.7.0-beta.9)
#
# Everything it starts is named l2n-upd-<pid> and removed at the end. Ports are
# random, never 5000; no .env is read.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OLD_REF="${1:-v3.7.0-beta.9}"
TAG="l2n-upd-$$"
WORK="$(mktemp -d "${TMPDIR:-/var/tmp}/$TAG.XXXXXX")"
cleanup() {
  docker rm -f "$TAG-app" "$TAG-proxy" >/dev/null 2>&1 || true
  docker volume rm "$TAG-data" >/dev/null 2>&1 || true
  docker network rm "$TAG-net" >/dev/null 2>&1 || true
  docker rmi "$TAG:old" "$TAG:new" "$TAG:next" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }

mkdir "$WORK/old" "$WORK/new"
git -C "$REPO" archive "$OLD_REF" | tar -x -C "$WORK/old"
(cd "$REPO" && git ls-files -co --exclude-standard -z | tar --null -T - -cf -) | tar -x -C "$WORK/new"
cp -r "$WORK/new" "$WORK/next"
echo "document.documentElement.dataset.build = 'next'" >>"$WORK/next/frontend-next/src/pages/Settings/index.tsx"
for version in old new next; do
  echo "[INFO] build $version"
  docker build -q -t "$TAG:$version" "$WORK/$version" >/dev/null 2>"$WORK/build.log" \
    || { tail -30 "$WORK/build.log"; exit 1; }
done

cat >"$WORK/env" <<ENV
FLASK_SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
V2_SECRET_ENCRYPTION_KEY=$(python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')
LINK2NAS_SINGLE_USER_MODE=true
V2_DATABASE_BACKEND=sqlite
V2_SQLITE_PATH=/app/data/link2nas_v2.sqlite3
V2_RATE_LIMIT_ENABLED=false
ENV
cat >"$WORK/nginx.conf" <<'NGINX'
server {
  listen 80;
  gzip on;
  gzip_proxied any;
  gzip_min_length 1;
  gzip_types application/javascript text/javascript text/css application/json;
  location / { proxy_pass http://link2nas:5000; }
}
NGINX
docker network create "$TAG-net" >/dev/null
L2N_TAG="$TAG" L2N_PORT="$(free_port)" L2N_PROXY_PORT="$(free_port)" L2N_WORK="$WORK" L2N_ENV="$WORK/env" \
  node "$REPO/scripts/tests/lib/docker_update.mjs"
