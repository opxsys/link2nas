#!/usr/bin/env bash
# The benchmark supervisor leaves no directory and no process behind.
#
#   scripts/tests/test_bench_cleanup.sh
set -euo pipefail
set -m # job control: a background supervisor can receive INT

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BASE="$(mktemp -d /var/tmp/link2nas-cleanup-test.XXXXXX)"
trap 'rm -rf "$BASE"' EXIT
MARK="$BASE/pids"

# A run: a child that ignores TERM, temporary files, then success, failure or a long wait.
cat >"$BASE/fake.sh" <<'FAKE'
bash -c 'trap "" TERM; sleep 300' &
echo $! >"$1"
: >"$(mktemp)"
case "$2" in ok) exit 0 ;; fail) exit 7 ;; *) sleep 300 ;; esac
FAKE

# The command itself, so that $! is the supervisor and not a shell around it.
SUPERVISED=(env TMPDIR="$BASE" bash -c 'source "$1"; shift; supervise PATH="$PATH" bash "$@"'
  _ "$REPO/scripts/bench/supervise.sh" "$BASE/fake.sh" "$MARK")

check() { # <label> <expected status> <status>
  local left pid
  left=("$BASE"/link2nas-bench.*)
  [[ ! -e "${left[0]}" ]] || { echo "[KO] $1: directory left"; exit 1; }
  pid="$(cat "$MARK")"
  for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
  ! kill -0 "$pid" 2>/dev/null || { echo "[KO] $1: process $pid left"; exit 1; }
  [[ "$2" == "$3" ]] || { echo "[KO] $1: status $3, expected $2"; exit 1; }
  echo "[OK] $1"
}

status=0; "${SUPERVISED[@]}" ok || status=$?; check success 0 "$status"
status=0; "${SUPERVISED[@]}" fail || status=$?; check failure 7 "$status"
for signal in INT:130 TERM:143 HUP:129; do
  rm -f "$MARK"
  "${SUPERVISED[@]}" wait &
  supervisor=$!
  for _ in $(seq 1 50); do [[ -s "$MARK" ]] && break; sleep 0.1; done
  kill -"${signal%:*}" "$supervisor"
  status=0; wait "$supervisor" || status=$?
  check "interrupted by ${signal%:*}" "${signal#*:}" "$status"
done

# What a killed supervisor left is removed by the next run; other directories are not.
mkdir "$BASE/link2nas-bench.stale" "$BASE/link2nas-bench.unmarked"
echo 999999999 >"$BASE/link2nas-bench.stale/.owner"
"${SUPERVISED[@]}" ok
[[ ! -e "$BASE/link2nas-bench.stale" && -d "$BASE/link2nas-bench.unmarked" ]] \
  || { echo "[KO] stale directories"; exit 1; }
echo "[OK] stale directory reaped, unmarked one kept"
