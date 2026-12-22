# Sourced by test_runtime_settings.sh: follows the dispatcher's real retry schedule.
#
# The delay after attempt N is N * 5 minutes. By default each delay is checked,
# then the event is made due in the test database. RUNTIME_RETRY_REAL_WAIT=1
# waits the real delays instead (about 50 minutes) and needs no database access.

RETRY_POLL_SECONDS=15
RETRY_MARGIN_SECONDS=90
RETRY_LIB_DIR="$(dirname "${BASH_SOURCE[0]}")"

fetch_event() {
  api_get "/api/v2/admin/notifications/events?limit=100" | jq -c ".[] | select(.id==\"$EVENT_ID\")"
}

run_dispatcher_pass() {
  api_post_json "/api/v2/admin/notifications/dispatcher/run-once" '{"limit":25}' >/dev/null
}

seconds_until() {
  python3 -c 'import sys; from datetime import UTC, datetime
print(round((datetime.fromisoformat(sys.argv[1]) - datetime.now(UTC)).total_seconds()))' "$1"
}

# Right after attempt N: the next one is N * 5 minutes away, and no earlier pass runs it.
check_backoff() {
  local attempts="$1" due remaining expected
  due="$(fetch_event | jq -r '.next_retry_at')"
  assert_non_empty "$due" "next_retry_at set after attempt $attempts"
  remaining="$(seconds_until "$due")"
  expected=$((attempts * 300))

  if (( remaining > expected || remaining < expected - 60 )); then
    echo "[FAIL] retry delay after attempt $attempts: ${remaining}s, expected about ${expected}s"
    exit 1
  fi
  echo "[OK] retry delay after attempt $attempts is about ${expected}s"

  run_dispatcher_pass
  check_event_state "$attempts" "retrying"
}

# Poll until attempt N has run: never before it is due, and within a bounded wait.
wait_for_attempt() {
  local attempt="$1" due remaining deadline current

  if [[ "${RUNTIME_RETRY_REAL_WAIT:-}" != "1" ]]; then
    python3 "$RETRY_LIB_DIR/advance_notification_retry.py" "$EVENT_ID"
  fi

  due="$(fetch_event | jq -r '.next_retry_at')"
  remaining="$(seconds_until "$due")"
  deadline=$((SECONDS + (remaining > 0 ? remaining : 0) + RETRY_MARGIN_SECONDS))
  echo "[INFO] waiting for attempt $attempt (due in ${remaining}s)"

  while true; do
    run_dispatcher_pass
    current="$(fetch_event | jq -r '.attempts')"

    if [[ "$current" == "$attempt" ]]; then
      # One second of slack for the rounding in seconds_until.
      if (( $(seconds_until "$due") > 1 )); then
        echo "[FAIL] attempt $attempt ran before it was due ($due)"
        exit 1
      fi
      return 0
    fi

    if (( SECONDS > deadline )); then
      echo "[FAIL] attempt $attempt did not run within the bounded wait (attempts=$current)"
      exit 1
    fi
    sleep "$RETRY_POLL_SECONDS"
  done
}
