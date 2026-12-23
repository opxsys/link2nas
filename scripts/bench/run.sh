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
  source "$REPO/scripts/bench/supervise.sh"
  supervise HOME="$HOME" PATH="$PATH" PYTHON="$PYTHON" \
    BENCH_REF="${BENCH_REF:-}" BENCH_OUT="${BENCH_OUT:-}" \
    BENCH_SIZES="${BENCH_SIZES:-100 1000 5000 10000}" \
    BENCH_GUNICORN_TIMEOUT="${BENCH_GUNICORN_TIMEOUT:-900}" \
    BENCH_HTTP_MAX_SECONDS="${BENCH_HTTP_MAX_SECONDS:-90}" \
    bash "${BASH_SOURCE[0]}" "$@"
fi

source "$REPO/scripts/bench/lib.sh"
APP="$WORK/app"
cleanup() {
  stop_instance
  echo "[INFO] results in ${OUT:-nowhere}"
}
trap cleanup EXIT

copy_tree "$BENCH_REF" "$APP"
OUT="${BENCH_OUT:-$(mktemp -d "$L2N_BASE/link2nas-results.XXXXXX")}"
mkdir -p "$OUT"
RESULTS="$OUT/$BACKEND.jsonl"
: >"$RESULTS"
start_instance
export BENCH_RESULTS="$RESULTS" BENCH_REVISION="$REVISION"

cd "$APP"
export PYTHONPATH="$APP"
step() { echo "[INFO] $1"; }
step "seed ($BACKEND, $REVISION, sizes: $BENCH_SIZES)"
"$PYTHON" "$BENCH/seed.py" >"$WORK/seed.log" 2>&1 || { tail -20 "$WORK/seed.log"; exit 1; }
step "internal calls (Flask test client)"
"$PYTHON" "$BENCH/inproc.py" 2>"$WORK/inproc.log" || { tail -20 "$WORK/inproc.log"; exit 1; }
step "HTTP (gunicorn)"
"$PYTHON" "$BENCH/httpbench.py" 2>"$WORK/http.log" || { tail -20 "$WORK/http.log"; exit 1; }
step "write cost (repositories)"
"$PYTHON" "$BENCH/writes.py" 2>"$WORK/writes.log" || { tail -20 "$WORK/writes.log"; exit 1; }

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
