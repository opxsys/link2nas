#!/usr/bin/env bash
# Throwaway Link2NAS instance for the user guide: empty SQLite database, private
# Redis, web server, scheduler and a simulated Real-Debrid. Nothing leaves the
# machine and everything is deleted when the script stops.
#
#   docs/user-guide/tools/instance.sh <built frontend dist> <env file to write>
#
# APP_VERSION sets the version shown by the interface.
# GUIDE_SEED=1 fills the instance with fictional data (seed.py) in the language
# given by GUIDE_LANG, with a simulated Prowlarr. Job statuses then stay as
# seeded: the scheduler is not started.
# GUIDE_SINGLE_USER=1 starts in single-user mode.
set -euo pipefail

TOOLS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$TOOLS/../../.." && pwd)"
PYTHON="${PYTHON:-$REPO/.venv/bin/python}"
BACKEND=sqlite

if [[ "${L2N_CLEAN_ENV:-}" != "1" ]]; then
  [[ $# -eq 2 && -f "$1/index.html" ]] || { echo "usage: $0 <built dist> <env file>" >&2; exit 2; }
  source "$REPO/scripts/bench/supervise.sh"
  supervise HOME="$HOME" PATH="$PATH" PYTHON="$PYTHON" APP_VERSION="${APP_VERSION:-}" \
    GUIDE_SINGLE_USER="${GUIDE_SINGLE_USER:-}" GUIDE_SEED="${GUIDE_SEED:-}" GUIDE_LANG="${GUIDE_LANG:-fr}" \
    bash "${BASH_SOURCE[0]}" "$(realpath "$1")" "$(realpath -m "$2")"
fi

source "$REPO/scripts/bench/lib.sh"
DIST="$1" ENV_OUT="$2"
APP="$WORK/app"
trap stop_instance EXIT

copy_tree "" "$APP"
rm -rf "$APP/frontend-next/dist" && cp -r "$DIST" "$APP/frontend-next/dist"
start_instance

export HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 NO_PROXY=127.0.0.1,localhost
export PYTHONPATH="$APP" PYTHONDONTWRITEBYTECODE=1
DEBRID_PORT="$(free_port)"
export REALDEBRID_BASE_URL="http://127.0.0.1:$DEBRID_PORT/rest/1.0"
export ALLDEBRID_BASE_URL="http://127.0.0.1:$DEBRID_PORT"
[[ -z "${GUIDE_SINGLE_USER:-}" ]] || export LINK2NAS_SINGLE_USER_MODE=true
export PROWLARR_PORT="$(free_port)"

cd "$APP"
"$PYTHON" "$TOOLS/fake_debrid.py" "$DEBRID_PORT" >"$WORK/debrid.log" 2>&1 &
PIDS+=($!)
"$PYTHON" "$TOOLS/fake_prowlarr.py" "$PROWLARR_PORT" >"$WORK/prowlarr.log" 2>&1 &
PIDS+=($!)
"$(dirname "$PYTHON")/gunicorn" -w 1 --threads 4 -b "127.0.0.1:$WEB_PORT" "app:create_app()" >"$WORK/web.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 120); do curl -sf -o /dev/null "$BASE_URL/health" && break; sleep 0.5; done
curl -sf -o /dev/null "$BASE_URL/health" || { tail -20 "$WORK/web.log" >&2; exit 1; }
if [[ -n "${GUIDE_SEED:-}" ]]; then
  PYTHONPATH="$APP:$TOOLS" "$PYTHON" "$TOOLS/seed.py" >"$WORK/seed.log" 2>&1 || { tail -20 "$WORK/seed.log" >&2; exit 1; }
else
  "$PYTHON" -m backend.services_v2.scheduler_loop >"$WORK/scheduler.log" 2>&1 &
  PIDS+=($!)
fi

printf 'BASE_URL=%s\n' "$BASE_URL" >"$ENV_OUT"
echo "READY $BASE_URL"
wait
