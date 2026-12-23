#!/usr/bin/env bash
# Run a full test suite against a throwaway instance of the current working tree.
#
#   scripts/tests/run_isolated_suite.sh sqlite|postgres
#
# Nothing is shared with a running instance: the code is copied without .env, the
# caller's environment is dropped, ports are random, and the database, Redis and
# SMTP sink belong to this run. PostgreSQL needs Docker (a --rm container).
#
# RUNTIME_RETRY_REAL_WAIT=1  wait the dispatcher's real retry delays (~50 minutes)
# PYTHON=/path/to/python     interpreter with requirements.txt (default: .venv)
set -euo pipefail

BACKEND="${1:-}"
[[ "$BACKEND" == sqlite || "$BACKEND" == postgres ]] || { echo "Usage: $0 sqlite|postgres" >&2; exit 2; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PYTHON="${PYTHON:-$REPO/.venv/bin/python}"
[[ -x "$PYTHON" ]] || { echo "[KO] No Python at $PYTHON; set PYTHON." >&2; exit 2; }

# Drop the caller's environment: no DSN, key or SMTP credential leaks into the run.
if [[ "${L2N_CLEAN_ENV:-}" != "1" ]]; then
  exec env -i L2N_CLEAN_ENV=1 HOME="$HOME" PATH="$PATH" PYTHON="$PYTHON" \
    RUNTIME_RETRY_REAL_WAIT="${RUNTIME_RETRY_REAL_WAIT:-}" TMPDIR="${TMPDIR:-/tmp}" \
    bash "${BASH_SOURCE[0]}" "$@"
fi

for tool in git curl jq redis-server sqlite3; do
  command -v "$tool" >/dev/null || { echo "[KO] Missing command: $tool" >&2; exit 2; }
done

WORK="$(mktemp -d "${TMPDIR%/}/link2nas-suite.XXXXXX")"
APP="$WORK/app"
PIDS=()
PG_CONTAINER=""
cleanup() {
  [[ ${#PIDS[@]} -eq 0 ]] || kill "${PIDS[@]}" 2>/dev/null || true
  [[ -z "$PG_CONTAINER" ]] || docker stop "$PG_CONTAINER" >/dev/null 2>&1 || true
  echo "[INFO] logs kept in $WORK"
}
trap cleanup EXIT

mkdir -p "$APP"
(cd "$REPO" && git ls-files -z --cached --others --exclude-standard \
  | grep -zvE '(^|/)\.env$' | xargs -0 cp --parents -t "$APP")
if [[ -d "$REPO/frontend-next/dist" ]]; then
  cp -r "$REPO/frontend-next/dist" "$APP/frontend-next/dist"
fi
cd "$APP"
[[ ! -e .env ]] || { echo "[KO] .env reached the copy" >&2; exit 2; }
git init -q && git add -A && git -c user.name=suite -c user.email=suite@example.invalid commit -qm copy

random() { "$PYTHON" -c "import secrets; print(secrets.token_hex($1))"; }
free_port() { "$PYTHON" -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
WEB_PORT="$(free_port)"; REDIS_PORT="$(free_port)"; SMTP_PORT="$(free_port)"

export PATH="$(dirname "$PYTHON"):$PATH"
export FLASK_SECRET_KEY="$(random 24)"
export V2_SECRET_ENCRYPTION_KEY="$("$PYTHON" -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
export DATA_DIR="$APP/data" USERDATA_DIR="$APP/data/userdata" TEMP_DIR="$APP/tmp" LOG_DIR="$APP/logs"
export V2_DATABASE_BACKEND="$BACKEND" V2_SQLITE_PATH="$APP/data/link2nas_v2.sqlite3"
export REDIS_HOST=127.0.0.1 REDIS_PORT REDIS_DB=0 REDIS_URL="redis://127.0.0.1:$REDIS_PORT/0"
export BASE_URL="http://127.0.0.1:$WEB_PORT" PUBLIC_BASE_URL="http://127.0.0.1:$WEB_PORT"
export ADMIN_EMAIL=admin@test.local ADMIN_PASSWORD="$(random 12)"
mkdir -p data tmp logs

if [[ "$BACKEND" == postgres ]]; then
  command -v docker >/dev/null || { echo "[KO] Missing command: docker" >&2; exit 2; }
  PG_PASSWORD="$(random 16)"
  PG_CONTAINER="l2n-suite-pg-$(random 4)"
  docker run -d --rm --name "$PG_CONTAINER" -e POSTGRES_PASSWORD="$PG_PASSWORD" \
    -e POSTGRES_USER=link2nas -e POSTGRES_DB=link2nas_suite -p 127.0.0.1::5432 postgres:16 >/dev/null
  for _ in $(seq 1 60); do
    docker exec "$PG_CONTAINER" pg_isready -h 127.0.0.1 -U link2nas >/dev/null 2>&1 && break
    sleep 1
  done
  PG_ADDRESS="$(docker port "$PG_CONTAINER" 5432/tcp | head -1)"
  export V2_POSTGRES_DSN="postgresql://link2nas:$PG_PASSWORD@$PG_ADDRESS/link2nas_suite"
  export DB_PATH=""   # the SQLite table check does not apply
fi

redis-server --port "$REDIS_PORT" --bind 127.0.0.1 --save '' --appendonly no >"$WORK/redis.log" 2>&1 &
PIDS+=($!)
"$PYTHON" scripts/tests/lib/smtp_sink.py "$SMTP_PORT" >"$WORK/smtp.log" 2>&1 &
PIDS+=($!)
sleep 1
gunicorn -w 1 -b "127.0.0.1:$WEB_PORT" "app:create_app()" >"$WORK/web.log" 2>&1 &
WEB_PID=$!
PIDS+=("$WEB_PID")
for _ in $(seq 1 60); do
  curl -s -o /dev/null "$BASE_URL/api/v2/me" && break
  sleep 0.5
done
kill -0 "$WEB_PID" 2>/dev/null || { echo "[KO] instance did not start, see $WORK/web.log" >&2; exit 1; }

"$PYTHON" - <<'PY'
import os, uuid
from werkzeug.security import generate_password_hash
from config import Settings
from backend.models.user import User
from backend.repositories.factory import build_repositories
from backend.utils.time import utc_now_iso
now = utc_now_iso()
build_repositories(Settings()).user_repository.create(User(
    id=str(uuid.uuid4()), email=os.environ["ADMIN_EMAIL"], display_name="Admin", role="super_admin",
    is_active=True, created_at=now, updated_at=now, email_verified_at=now,
    email_verification_token=str(uuid.uuid4()),
    password_hash=generate_password_hash(os.environ["ADMIN_PASSWORD"])))
PY

# Preconditions of the suite: SMTP configured, and a default provider (never called).
SMTP_HOST=127.0.0.1 SMTP_PORT="$SMTP_PORT" SMTP_USERNAME=sink SMTP_PASSWORD=sink \
  bash scripts/setup/ensure_smtp_settings.sh >"$WORK/setup.log" 2>&1
TOKEN="$(curl -sS -X POST "$BASE_URL/api/v2/auth/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$ADMIN_EMAIL\",\"password\":\"$ADMIN_PASSWORD\"}" | jq -r .token)"
curl -sSf -o /dev/null -X POST "$BASE_URL/api/v2/providers" -H "X-Api-Key: $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"provider_type":"realdebrid","name":"suite-dummy","api_key":"dummy","is_default":true}'

status=0
"scripts/test_v3_$BACKEND.sh" >"$WORK/suite.log" 2>&1 || status=$?
grep -c '^RUN ' "$WORK/suite.log" | sed 's/^/[INFO] scripts started: /'
if [[ $status -ne 0 ]]; then
  grep '^RUN ' "$WORK/suite.log" | tail -1
  tail -20 "$WORK/suite.log"
fi
echo "[INFO] $BACKEND suite exit status: $status"
exit "$status"
