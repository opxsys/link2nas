# Runs a throwaway-instance script and removes all it created, whatever happens.
#
#   supervise [NAME=value ...] bash <script> [args]
#
# The script runs in its own process group with a clean environment, in a work
# directory that also receives its temporary files. On success, failure, INT,
# TERM or HUP the whole group is stopped, the PostgreSQL container it recorded is
# stopped and the directory is removed. L2N_KEEP_WORK=1 keeps it, to debug.
# Work directories default to /var/tmp, which is on disk, unlike many /tmp.
#
# A supervisor killed with SIGKILL cannot clean up: the next run does.

L2N_PREFIX=link2nas-bench

# Removes what runs that are no longer alive left behind. Only our directories.
reap_stale_work() {
  local dir owner
  for dir in "$1/$L2N_PREFIX".*; do
    [[ -f "$dir/.owner" ]] || continue
    owner="$(cat "$dir/.owner")"
    [[ "$owner" =~ ^[0-9]+$ ]] && ! kill -0 "$owner" 2>/dev/null || continue
    stop_recorded_container "$dir"
    rm -rf "$dir"
  done
}

stop_recorded_container() {
  local name
  [[ -f "$1/.container" ]] || return 0
  name="$(cat "$1/.container")"
  [[ "$name" != l2n-bench-pg-* ]] || docker stop "$name" >/dev/null 2>&1 || true
}

supervised_cleanup() {
  local status=$? _
  trap '' INT TERM HUP
  if [[ -n "$L2N_GROUP" ]]; then
    kill -TERM -- "-$L2N_GROUP" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 -- "-$L2N_GROUP" 2>/dev/null || break; sleep 0.1; done
    kill -KILL -- "-$L2N_GROUP" 2>/dev/null || true
  fi
  stop_recorded_container "$L2N_WORK_DIR"
  if [[ "${L2N_KEEP_WORK:-}" == "1" ]]; then
    echo "[INFO] work directory kept: $L2N_WORK_DIR" >&2
  else
    rm -rf "$L2N_WORK_DIR"
  fi
  exit "$status"
}

supervise() {
  local base="${TMPDIR:-/var/tmp}"
  base="${base%/}"
  reap_stale_work "$base"
  L2N_WORK_DIR="$(mktemp -d "$base/$L2N_PREFIX.XXXXXX")"
  L2N_GROUP=""
  echo $$ >"$L2N_WORK_DIR/.owner"
  mkdir "$L2N_WORK_DIR/tmp"
  trap supervised_cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  setsid env -i L2N_CLEAN_ENV=1 L2N_WORK="$L2N_WORK_DIR" L2N_BASE="$base" TMPDIR="$L2N_WORK_DIR/tmp" "$@" &
  L2N_GROUP=$!
  local status=0
  wait "$L2N_GROUP" || status=$?
  exit "$status"
}
