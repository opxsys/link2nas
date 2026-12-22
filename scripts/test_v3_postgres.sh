#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

source "$ROOT_DIR/scripts/tests/lib/target.sh"
export BASE_URL

export ADMIN_EMAIL="${ADMIN_EMAIL:-admin@test.local}"
export ADMIN_PASSWORD="${ADMIN_PASSWORD:-}"
export ADMIN_API_KEY="${ADMIN_API_KEY:-}"

export V2_DATABASE_BACKEND="postgres"
: "${V2_POSTGRES_DSN:?V2_POSTGRES_DSN is required: the database of the instance under test}"
export V2_POSTGRES_DSN

unset POSTGRES_DSN
unset TOKEN

echo "=== test_v3_postgres ==="
echo "Backend=$V2_DATABASE_BACKEND"
echo "BASE_URL=$BASE_URL"
echo "ADMIN_EMAIL=$ADMIN_EMAIL"
echo "V2_POSTGRES_DSN set: yes"
echo

scripts/test_v3_full.sh

echo
echo "=== test_v3_postgres: OK ==="