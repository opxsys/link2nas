#!/usr/bin/env bash
# Smoke test of one already built image, as it will be published.
#
#   scripts/ci/smoke_image.sh <image> sqlite|postgres
#
# Redis, the database, the web process, the worker and the scheduler run on a
# private network with secrets made for this run. The web port is random, never
# 5000; no .env is read. Everything is removed on exit.
set -euo pipefail

IMAGE="${1:?Usage: $0 <image> sqlite|postgres}"
BACKEND="${2:?Usage: $0 <image> sqlite|postgres}"
[[ "$BACKEND" == sqlite || "$BACKEND" == postgres ]] || { echo "Unknown backend $BACKEND" >&2; exit 2; }
for tool in docker curl jq python3; do
  command -v "$tool" >/dev/null || { echo "[KO] Missing command: $tool" >&2; exit 2; }
done

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ID="l2n-smoke-$$-$RANDOM"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/$ID.XXXXXX")"
cleanup() {
  status=$?
  [[ $status -eq 0 ]] || for name in web worker scheduler; do
    echo "--- $name"; docker logs --tail 60 "$ID-$name" 2>&1 | sed -E 's/token=[^ &"]+/token=***/g' || true
  done
  docker rm -fv "$ID-web" "$ID-worker" "$ID-scheduler" "$ID-redis" "$ID-postgres" >/dev/null 2>&1 || true
  docker volume rm "$ID" >/dev/null 2>&1 || true
  docker network rm "$ID" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

secret() { python3 -c "$1"; }
PG_PASSWORD="$(secret 'import secrets; print(secrets.token_hex(16))')"
cat >"$WORK/env" <<ENV
FLASK_SECRET_KEY=$(secret 'import secrets; print(secrets.token_hex(32))')
V2_SECRET_ENCRYPTION_KEY=$(secret 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())')
REDIS_URL=redis://redis:6379/0
V2_DATABASE_BACKEND=$BACKEND
V2_SQLITE_PATH=/app/data/link2nas_v2.sqlite3
V2_POSTGRES_DSN=postgresql://link2nas:$PG_PASSWORD@postgres:5432/link2nas
ENV

docker network create "$ID" >/dev/null
docker run -d --name "$ID-redis" --network "$ID" --network-alias redis redis:7-alpine >/dev/null
if [[ "$BACKEND" == postgres ]]; then
  docker run -d --name "$ID-postgres" --network "$ID" --network-alias postgres -e POSTGRES_USER=link2nas \
    -e POSTGRES_DB=link2nas -e POSTGRES_PASSWORD="$PG_PASSWORD" postgres:16 >/dev/null
  for _ in $(seq 1 60); do
    docker exec "$ID-postgres" pg_isready -h 127.0.0.1 -U link2nas >/dev/null 2>&1 && break; sleep 1
  done
fi
app() { # name, then docker run options and command
  local name="$1"; shift
  docker run -d --name "$ID-$name" --network "$ID" --env-file "$WORK/env" -v "$ID:/app/data" "$@" >/dev/null
}
app web -p 127.0.0.1::5000 "$IMAGE"
export BASE_URL="http://$(docker port "$ID-web" 5000/tcp | head -1)"
for _ in $(seq 1 90); do curl -sf -o /dev/null "$BASE_URL/health" && break; sleep 1; done
curl -sf -o /dev/null "$BASE_URL/health" || { echo "[KO] The image did not start" >&2; exit 1; }
app worker "$IMAGE" python worker.py
app scheduler "$IMAGE" python -m backend.services_v2.scheduler_loop

# The interface the image carries: the page, then every file it names.
page="$(curl -sf "$BASE_URL/")"
assets="$(grep -o '/assets/[^"]*' <<<"$page")"
[[ -n "$assets" ]] || { echo "[KO] The page names no file" >&2; exit 1; }
for asset in $assets; do curl -sf -o /dev/null "$BASE_URL$asset"; done
echo "[OK] interface served"

export ADMIN_EMAIL="admin@test.local"
export ADMIN_PASSWORD="$(secret 'import secrets; print("Aa1!" + secrets.token_hex(12))')"
curl -sf -o /dev/null -X POST "$BASE_URL/api/v2/setup/first-admin" -H "Content-Type: application/json" \
  -d "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PASSWORD\",\"display_name\":\"CI Admin\"}"
bash "$ROOT/scripts/test_v3_smoke.sh"

for name in web worker scheduler; do
  [[ "$(docker inspect -f '{{.State.Running}}' "$ID-$name")" == true ]] || { echo "[KO] $name stopped" >&2; exit 1; }
done
echo "[OK] $IMAGE ($BACKEND)"
