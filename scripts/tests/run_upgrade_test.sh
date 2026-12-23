#!/usr/bin/env bash
# Upgrade a populated database written by an older release to the working tree.
#
#   scripts/tests/run_upgrade_test.sh sqlite|postgres [old ref, default v3.7.0-beta.9]
#
# The old code creates and fills the database. The first start of the new code is
# killed while migrating, then four start at once. Responses and the old columns
# must be unchanged, and a later start must change nothing. The old code is then
# run again on the migrated database, writes to it, and the new code returns. The plans of the job queries are printed for both versions.
# Throwaway instance, as for scripts/bench/run.sh.
set -euo pipefail

BACKEND="${1:-}"
[[ "$BACKEND" == sqlite || "$BACKEND" == postgres ]] || { echo "Usage: $0 sqlite|postgres [old ref]" >&2; exit 2; }
OLD_REF="${2:-v3.7.0-beta.9}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PYTHON="${PYTHON:-$REPO/.venv/bin/python}"
[[ -x "$PYTHON" ]] || { echo "[KO] No Python at $PYTHON; set PYTHON." >&2; exit 2; }

if [[ "${L2N_CLEAN_ENV:-}" != "1" ]]; then
  source "$REPO/scripts/bench/supervise.sh"
  supervise HOME="$HOME" PATH="$PATH" PYTHON="$PYTHON" \
    bash "${BASH_SOURCE[0]}" "$@"
fi

source "$REPO/scripts/bench/lib.sh"
trap stop_instance EXIT
copy_tree "$OLD_REF" "$WORK/app-old"; OLD="$REVISION"
copy_tree "" "$WORK/app-new"; NEW="$REVISION"
start_instance
export BENCH_SIZES="100 1000 10000"
CHECK="$REPO/scripts/tests/lib/upgrade_check.py"
# guard.py is imported from the benchmarks; the application from the copy.
run() { (cd "$WORK/$1" && PYTHONPATH="$WORK/$1:$BENCH" "$PYTHON" "${@:2}" 2>>"$WORK/upgrade.log") \
  || { tail -20 "$WORK/upgrade.log" >&2; exit 1; }; }

echo "[INFO] $BACKEND: $OLD writes the database"
run app-old "$BENCH/seed.py"
run app-old "$CHECK" prepare
run app-old "$CHECK" snapshot "$WORK/before.json"

start_new() {
  local starts=() pid
  for _ in 1 2 3 4; do
    run app-new -c "from config import Settings; from backend.repositories.factory import build_repositories; build_repositories(Settings())" &
    starts+=($!)
  done
  for pid in "${starts[@]}"; do wait "$pid" || { echo "[KO] a concurrent start failed" >&2; exit 1; }; done
}

echo "[INFO] $BACKEND: first start of $NEW, killed while migrating"
run app-new "$CHECK" interrupt
echo "[INFO] $BACKEND: 4 starts at once resume it"
start_new
run app-new "$CHECK" check-filled
run app-new "$CHECK" snapshot "$WORK/after.json" "$WORK/before.json"
run app-new "$CHECK" snapshot "$WORK/again.json" "$WORK/before.json"
run app-new "$CHECK" compare "$WORK/before.json" "$WORK/after.json" "$WORK/again.json"

echo "[INFO] $BACKEND: back to $OLD on the migrated database"
run app-old "$CHECK" snapshot "$WORK/rollback.json" "$WORK/before.json"
run app-old "$CHECK" compare "$WORK/before.json" "$WORK/rollback.json" "$WORK/rollback.json" >"$WORK/rollback.log" \
  || { cat "$WORK/rollback.log"; exit 1; }
tail -2 "$WORK/rollback.log"
run app-old "$CHECK" old-writes
echo "[INFO] $BACKEND: and forward to $NEW again"
start_new
run app-new "$CHECK" check-old-writes
