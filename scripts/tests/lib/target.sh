# Sourced by every script that sends requests to a running instance.
#
# There is deliberately no default target: port 5000 is where a real instance
# usually listens, and these scripts create users and change settings.
# scripts/tests/run_isolated_suite.sh provides a throwaway instance.

if [[ -z "${BASE_URL:-}" ]]; then
  echo "[KO] BASE_URL is required: name the instance under test explicitly." >&2
  echo "     For a throwaway instance: scripts/tests/run_isolated_suite.sh sqlite" >&2
  exit 2
fi

if [[ "$BASE_URL" =~ :5000(/|$) && "${LINK2NAS_TEST_ALLOW_PORT_5000:-}" != "1" ]]; then
  echo "[KO] Refusing port 5000, where a real instance usually listens: $BASE_URL" >&2
  echo "     Set LINK2NAS_TEST_ALLOW_PORT_5000=1 only if that instance is disposable." >&2
  exit 2
fi

export BASE_URL
