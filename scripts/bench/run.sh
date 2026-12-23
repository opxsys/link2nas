#!/usr/bin/env bash
# Benchmark the jobs API against a throwaway instance. See README.md.
#
#   scripts/bench/run.sh sqlite|postgres [--browser]
#
# Nothing is shared with a running instance: the code is copied without .env, the
# caller's environment is dropped, ports are random (never 5000), and the
# database and Redis belong to this run. Only what this script started is stopped.
set -euo pipefail

BACKEND="${1:-}"
[[ "$BACKEND" == sqlite || "$BACKEND" == postgres ]] || { echo "Usage: $0 sqlite|postgres [--browser]" >&2; exit 2; }
BROWSER="${2:-}"
[[ -z "$BROWSER" || "$BROWSER" == --browser ]] || { echo "Unknown option: $BROWSER" >&2; exit 2; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PYTHON="${PYTHON:-$REPO/.venv/bin/python}"
[[ -x "$PYTHON" ]] || { echo "[KO] No Python at $PYTHON; set PYTHON." >&2; exit 2; }

if [[ "${L2N_CLEAN_ENV:-}" != "1" ]]; then
  exec env -i L2N_CLEAN_ENV=1 HOME="$HOME" PATH="$PATH" PYTHON="$PYTHON" TMPDIR="${TMPDIR:-/tmp}" \
    BENCH_REF="${BENCH_REF:-}" BENCH_OUT="${BENCH_OUT:-}" \
    BENCH_SIZES="${BENCH_SIZES:-100 1000 5000 10000}" \
    BENCH_GUNICORN_TIMEOUT="${BENCH_GUNICORN_TIMEOUT:-900}" \
    BENCH_HTTP_MAX_SECONDS="${BENCH_HTTP_MAX_SECONDS:-90}" \
    bash "${BASH_SOURCE[0]}" "$@"
fi

for tool in git redis-server curl; do
  command -v "$tool" >/dev/null || { echo "[KO] Missing command: $tool" >&2; exit 2; }
done

WORK="$(mktemp -d "${TMPDIR%/}/link2nas-bench.XXXXXX")"
APP="$WORK/app"
BENCH="$REPO/scripts/bench"
PIDS=()
PG_CONTAINER=""
cleanup() {
  [[ ${#PIDS[@]} -eq 0 ]] || kill "${PIDS[@]}" 2>/dev/null || true
  [[ -z "$PG_CONTAINER" ]] || docker stop "$PG_CONTAINER" >/dev/null 2>&1 || true
  rm -rf "$APP" "$WORK/data" "$WORK/env"
  echo "[INFO] results and logs in $WORK and ${OUT:-nowhere}"
}
trap cleanup EXIT

mkdir -p "$APP" "$WORK/data"
if [[ -n "$BENCH_REF" ]]; then
  REVISION="$(git -C "$REPO" rev-parse --short "$BENCH_REF^{commit}")"
  git -C "$REPO" archive "$REVISION" | tar -x -C "$APP"
else
  REVISION="$(git -C "$REPO" rev-parse --short HEAD)+worktree"
  (cd "$REPO" && git ls-files -z --cached --others --exclude-standard \
    | grep -zvE '(^|/)\.env$' | xargs -0 cp --parents -t "$APP")
fi
[[ ! -e "$APP/.env" ]] || { echo "[KO] .env reached the copy" >&2; exit 2; }
OUT="${BENCH_OUT:-$WORK/results}"
mkdir -p "$OUT"
RESULTS="$OUT/$BACKEND.jsonl"
: >"$RESULTS"

random() { "$PYTHON" -c "import secrets; print(secrets.token_hex($1))"; }
free_port() {
  "$PYTHON" -c 'import socket
while True:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    if p != 5000: break
print(p)'
}
WEB_PORT="$(free_port)"; REDIS_PORT="$(free_port)"

export FLASK_SECRET_KEY="$(random 24)"
export V2_SECRET_ENCRYPTION_KEY="$("$PYTHON" -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
export DATA_DIR="$WORK/data" USERDATA_DIR="$WORK/data/userdata" TEMP_DIR="$WORK/data/tmp" LOG_DIR="$WORK/data/logs"
export V2_DATABASE_BACKEND="$BACKEND" V2_SQLITE_PATH="$WORK/data/bench.sqlite3"
export REDIS_HOST=127.0.0.1 REDIS_PORT REDIS_DB=0 REDIS_URL="redis://127.0.0.1:$REDIS_PORT/0"
export BASE_URL="http://127.0.0.1:$WEB_PORT" PUBLIC_BASE_URL="http://127.0.0.1:$WEB_PORT"
export V2_RATE_LIMIT_ENABLED=false
export BENCH_WORK="$WORK" BENCH_STATE="$WORK/state.json" BENCH_RESULTS="$RESULTS" BENCH_REVISION="$REVISION"

if [[ "$BACKEND" == postgres ]]; then
  command -v docker >/dev/null || { echo "[KO] Missing command: docker" >&2; exit 2; }
  PG_PASSWORD="$(random 16)"
  PG_CONTAINER="l2n-bench-pg-$(random 4)"
  docker run -d --rm --name "$PG_CONTAINER" -e POSTGRES_PASSWORD="$PG_PASSWORD" \
    -e POSTGRES_USER=link2nas -e POSTGRES_DB=link2nas_bench -p 127.0.0.1::5432 postgres:16 >/dev/null
  for _ in $(seq 1 60); do
    docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U link2nas >/dev/null 2>&1 && break
    sleep 1
  done
  export V2_POSTGRES_DSN="postgresql://link2nas:$PG_PASSWORD@$(docker port "$PG_CONTAINER" 5432/tcp | head -1)/link2nas_bench"
fi

redis-server --port "$REDIS_PORT" --bind 127.0.0.1 --save '' --appendonly no >"$WORK/redis.log" 2>&1 &
PIDS+=($!)

cd "$APP"
export PYTHONPATH="$APP"
step() { echo "[INFO] $1"; }
step "seed ($BACKEND, $REVISION, sizes: $BENCH_SIZES)"
"$PYTHON" "$BENCH/seed.py" >"$WORK/seed.log" 2>&1 || { tail -20 "$WORK/seed.log"; exit 1; }
step "internal calls (Flask test client)"
"$PYTHON" "$BENCH/inproc.py" 2>"$WORK/inproc.log" || { tail -20 "$WORK/inproc.log"; exit 1; }
step "HTTP (gunicorn)"
"$PYTHON" "$BENCH/httpbench.py" 2>"$WORK/http.log" || { tail -20 "$WORK/http.log"; exit 1; }

if [[ "$BROWSER" == --browser ]]; then
  [[ -d "$REPO/frontend-next/dist" ]] || { echo "[KO] Build frontend-next first." >&2; exit 2; }
  [[ -d "$REPO/scripts/tests/e2e/node_modules" ]] || { echo "[KO] Run npm ci in scripts/tests/e2e first." >&2; exit 2; }
  cp -r "$REPO/frontend-next/dist" "$APP/frontend-next/dist"
  step "browser (captured job lists, backend time excluded)"
  "$(dirname "$PYTHON")/gunicorn" -w 2 --threads 4 -b "127.0.0.1:$WEB_PORT" "app:create_app()" >"$WORK/web.log" 2>&1 &
  PIDS+=($!)
  for _ in $(seq 1 60); do curl -sf -o /dev/null "$BASE_URL/health" && break; sleep 0.5; done
  env HOME="$HOME" node "$BENCH/browser.mjs"
fi
