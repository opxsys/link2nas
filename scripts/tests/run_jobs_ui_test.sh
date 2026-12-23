#!/usr/bin/env bash
# The Jobs page and the Dashboard in a real browser, against a throwaway instance holding 100, 1000
# and 10000 jobs: scenarios, timings and screenshots.
#
#   (cd frontend-next && npm run build) && scripts/tests/run_jobs_ui_test.sh sqlite|postgres
#
# UI_DIST=/path/to/dist  serves another build (to measure a previous interface)
# UI_STEPS=measure       skips the scenarios, which need the paginated page
#          polling       only the polling scenarios (several minutes)
#          pollmeasure   one minute of polling per page and situation
#          update        only the routes and update scenarios
#          loadmeasure   load times and transferred bytes, cold and warm cache
#          soak          200 visits then UI_SOAK_MINUTES (6) of polling
# UI_OUT=/path           keeps results and screenshots there
# UI_SIZES="100 1000"    other account sizes (the scenarios expect the default three)
#
# Isolation is that of scripts/bench: no .env, random ports, own database.
set -euo pipefail

BACKEND="${1:-}"
[[ "$BACKEND" == sqlite || "$BACKEND" == postgres ]] || { echo "Usage: $0 sqlite|postgres" >&2; exit 2; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PYTHON="${PYTHON:-$REPO/.venv/bin/python}"
[[ -x "$PYTHON" ]] || { echo "[KO] No Python at $PYTHON; set PYTHON." >&2; exit 2; }

if [[ "${L2N_CLEAN_ENV:-}" != "1" ]]; then
  source "$REPO/scripts/bench/supervise.sh"
  supervise HOME="$HOME" PATH="$PATH" PYTHON="$PYTHON" LD_LIBRARY_PATH="${LD_LIBRARY_PATH:-}" \
    UI_VERBOSE="${UI_VERBOSE:-}" UI_DIST="${UI_DIST:-}" UI_STEPS="${UI_STEPS:-scenarios measure dashboard}" UI_OUT="${UI_OUT:-}" UI_SOAK_MINUTES="${UI_SOAK_MINUTES:-}" \
    BENCH_SIZES="${UI_SIZES:-100 1000 10000}" bash "${BASH_SOURCE[0]}" "$@"
fi

source "$REPO/scripts/bench/lib.sh"
APP="$WORK/app"
OUT="${UI_OUT:-$(mktemp -d "$L2N_BASE/link2nas-results.XXXXXX")}"
mkdir -p "$OUT"
cleanup() {
  status=$?
  [[ $status -eq 0 ]] || tail -n 200 "$WORK/web.log" >"$OUT/web-failure.log" 2>/dev/null || true
  stop_instance
  echo "[INFO] results in $OUT"
}
trap cleanup EXIT

DIST="${UI_DIST:-$REPO/frontend-next/dist}"
[[ -f "$DIST/index.html" ]] || { echo "[KO] No build at $DIST; run npm run build in frontend-next." >&2; exit 2; }
[[ -d "$REPO/scripts/tests/e2e/node_modules" ]] || { echo "[KO] Run npm ci in scripts/tests/e2e first." >&2; exit 2; }

copy_tree "" "$APP"
mkdir -p "$APP/frontend-next"
rm -rf "$APP/frontend-next/dist"
cp -r "$DIST" "$APP/frontend-next/dist"
start_instance
export BENCH_RESULTS="$OUT/$BACKEND.jsonl" BENCH_REVISION="$REVISION" UI_OUT="$OUT" UI_STEPS PYTHON BENCH APP
: >"$BENCH_RESULTS"

cd "$APP"
export PYTHONPATH="$APP"
echo "[INFO] seed ($BACKEND, $BENCH_SIZES)"
"$PYTHON" "$BENCH/seed.py" >"$WORK/seed.log" 2>&1 || { tail -20 "$WORK/seed.log"; exit 1; }
PYTHONPATH="$APP:$BENCH" "$PYTHON" "$REPO/scripts/tests/lib/dashboard_seed.py" >>"$WORK/seed.log" 2>&1 \
  || { tail -20 "$WORK/seed.log"; exit 1; }
"$(dirname "$PYTHON")/gunicorn" -w 2 --threads 4 -t 900 -b "127.0.0.1:$WEB_PORT" "app:create_app()" >"$WORK/web.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 120); do curl -sf -o /dev/null "$BASE_URL/health" && break; sleep 0.5; done
env HOME="$HOME" node "$REPO/scripts/tests/lib/jobs_ui.mjs"
