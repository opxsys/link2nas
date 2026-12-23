# Shared by run.sh and ../tests/run_upgrade_test.sh: a throwaway instance with its
# own directory, ports, database and Redis. Source it after `env -i`.
# Needs REPO, PYTHON, BACKEND and the work directory given by supervise.sh.
# Sets WORK, BENCH, and the application environment.

for tool in git redis-server curl; do
  command -v "$tool" >/dev/null || { echo "[KO] Missing command: $tool" >&2; exit 2; }
done

WORK="${L2N_WORK:?Source supervise.sh and call supervise first}"
BENCH="$REPO/scripts/bench"
PIDS=()
PG_CONTAINER=""

# Stops only what this run started. supervise.sh removes the work directory.
stop_instance() {
  [[ ${#PIDS[@]} -eq 0 ]] || kill "${PIDS[@]}" 2>/dev/null || true
  [[ -z "$PG_CONTAINER" ]] || docker stop "$PG_CONTAINER" >/dev/null 2>&1 || true
}

# copy_tree <git ref, or empty for the working tree> <destination>; sets REVISION.
copy_tree() {
  mkdir -p "$2"
  if [[ -n "$1" ]]; then
    REVISION="$(git -C "$REPO" rev-parse --short "$1^{commit}")"
    git -C "$REPO" archive "$REVISION" | tar -x -C "$2"
  else
    REVISION="$(git -C "$REPO" rev-parse --short HEAD)+worktree"
    (cd "$REPO" && git ls-files -z --cached --others --exclude-standard \
      | grep -zvE '(^|/)\.env$' | xargs -0 cp --parents -t "$2")
  fi
  [[ ! -e "$2/.env" ]] || { echo "[KO] .env reached the copy" >&2; exit 2; }
}

random() { "$PYTHON" -c "import secrets; print(secrets.token_hex($1))"; }
free_port() {
  "$PYTHON" -c 'import socket
while True:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    if p != 5000: break
print(p)'
}

start_instance() {
  mkdir -p "$WORK/data"
  WEB_PORT="$(free_port)"; REDIS_PORT="$(free_port)"

  export FLASK_SECRET_KEY="$(random 24)"
  export V2_SECRET_ENCRYPTION_KEY="$("$PYTHON" -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
  export DATA_DIR="$WORK/data" USERDATA_DIR="$WORK/data/userdata" TEMP_DIR="$WORK/data/tmp" LOG_DIR="$WORK/data/logs"
  export V2_DATABASE_BACKEND="$BACKEND" V2_SQLITE_PATH="$WORK/data/bench.sqlite3"
  export REDIS_HOST=127.0.0.1 REDIS_PORT REDIS_DB=0 REDIS_URL="redis://127.0.0.1:$REDIS_PORT/0"
  export BASE_URL="http://127.0.0.1:$WEB_PORT" PUBLIC_BASE_URL="http://127.0.0.1:$WEB_PORT"
  export V2_RATE_LIMIT_ENABLED=false
  export BENCH_WORK="$WORK" BENCH_STATE="$WORK/state.json"

  if [[ "$BACKEND" == postgres ]]; then
    command -v docker >/dev/null || { echo "[KO] Missing command: docker" >&2; exit 2; }
    local password; password="$(random 16)"
    PG_CONTAINER="l2n-bench-pg-$(random 4)"
    echo "$PG_CONTAINER" >"$WORK/.container"
    docker run -d --rm --name "$PG_CONTAINER" -e POSTGRES_PASSWORD="$password" \
      -e POSTGRES_USER=link2nas -e POSTGRES_DB=link2nas_bench -p 127.0.0.1::5432 postgres:16 >/dev/null
    for _ in $(seq 1 60); do
      docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U link2nas >/dev/null 2>&1 && break
      sleep 1
    done
    export V2_POSTGRES_DSN="postgresql://link2nas:$password@$(docker port "$PG_CONTAINER" 5432/tcp | head -1)/link2nas_bench"
  fi

  redis-server --port "$REDIS_PORT" --bind 127.0.0.1 --save '' --appendonly no >"$WORK/redis.log" 2>&1 &
  PIDS+=($!)
}
