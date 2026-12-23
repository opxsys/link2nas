# Sourced by scripts that import the application and write to its database
# directly. Such code reads .env and follows its database settings, whatever
# BASE_URL says, so both conditions below are required.

if [[ -e .env && "${LINK2NAS_TEST_ALLOW_DOTENV:-}" != "1" ]]; then
  echo "[KO] A .env file is present: this script would use that instance's database." >&2
  echo "     Use scripts/tests/run_isolated_suite.sh, or set LINK2NAS_TEST_ALLOW_DOTENV=1" >&2
  echo "     only if .env belongs to a disposable instance." >&2
  exit 2
fi

if [[ -z "${V2_SQLITE_PATH:-}${V2_POSTGRES_DSN:-}" ]]; then
  echo "[KO] Name the database under test: V2_SQLITE_PATH or V2_POSTGRES_DSN." >&2
  exit 2
fi
