#!/usr/bin/env bash
# Throwaway Link2NAS filled with fictional data, for screenshots and checks.
# Same isolation as scripts/bench: copy of a revision, random ports (never 5000),
# own Redis and SQLite, outbound HTTP blocked. Runs until it is stopped.
#
#   docs/ux-audit/tools/instance.sh <git-ref|worktree> <built dist> <env file to write>
set -euo pipefail

TOOLS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$TOOLS/../../.." && pwd)"
PYTHON="$REPO/.venv/bin/python"
BACKEND=sqlite
if [[ "${L2N_CLEAN_ENV:-}" != "1" ]]; then
  [[ $# -eq 3 && -f "$2/index.html" ]] || { echo "usage: $0 <git-ref|worktree> <built dist> <env file>" >&2; exit 2; }
  source "$REPO/scripts/bench/supervise.sh"
  supervise HOME="$HOME" PATH="$PATH" bash "${BASH_SOURCE[0]}" "$1" "$(realpath "$2")" "$(realpath -m "$3")"
fi
source "$REPO/scripts/bench/lib.sh"

REF="$1" DIST="$2" ENV_OUT="$3"
APP="$WORK/app"
trap stop_instance EXIT
[[ "$REF" != worktree ]] || REF=""
copy_tree "$REF" "$APP"
rm -rf "$APP/frontend-next/dist" && cp -r "$DIST" "$APP/frontend-next/dist"
start_instance
export HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 NO_PROXY=127.0.0.1,localhost
export PYTHONPATH="$APP" ADMIN_EMAIL=admin@exemple.test ADMIN_PASSWORD="$(random 12)" PROWLARR_PORT="$(free_port)"
cd "$APP"
"$PYTHON" "$TOOLS/fake_prowlarr.py" "$PROWLARR_PORT" >"$WORK/prowlarr.log" 2>&1 &
PIDS+=($!)
"$(dirname "$PYTHON")/gunicorn" -w 2 --threads 4 -t 120 -b "127.0.0.1:$WEB_PORT" "app:create_app()" >"$WORK/web.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 120); do curl -sf -o /dev/null "$BASE_URL/health" && break; sleep 0.5; done
"$PYTHON" "$TOOLS/seed_demo.py" >"$WORK/seed.log" 2>&1 || { tail -20 "$WORK/seed.log" >&2; exit 1; }
grep -E '^(!!|seeded)' "$WORK/seed.log" || true
(umask 077; printf 'BASE_URL=%s\nADMIN_EMAIL=%s\nADMIN_PASSWORD=%s\n' "$BASE_URL" "$ADMIN_EMAIL" "$ADMIN_PASSWORD" >"$ENV_OUT")
echo "READY $BASE_URL ($REVISION)"
wait
