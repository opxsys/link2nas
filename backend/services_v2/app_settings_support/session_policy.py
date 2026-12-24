"""The session inactivity delay, and the sessions a change of delay must not revive.

The delay and revoked_before are stored in one value and written under a lock, so
a request always reads a consistent pair: a session idle beyond the delay in force
when it was changed stays expired under any later delay.
"""
import json
from datetime import UTC, datetime, timedelta

from .validation import AppSettingsValidationError, validate_int

DELAY_KEY = "session_inactivity_minutes"
REVOKED_KEY = "session_revoked_before"
MINIMUM, MAXIMUM = 5, 24 * 60


def validate_delay(value) -> int:
    """0 disables the expiry; otherwise 5 minutes to 24 hours."""
    if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
        raise AppSettingsValidationError(f"{DELAY_KEY} must be an integer")
    minutes = validate_int(value, DELAY_KEY, min_value=0, max_value=MAXIMUM)
    if 0 < minutes < MINIMUM:
        raise AppSettingsValidationError(f"{DELAY_KEY} must be 0 (disabled) or >= {MINIMUM}")
    return minutes


def _stored(value_json: str | None) -> dict:
    try:
        value = json.loads(value_json or "{}")
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def read_policy(value_json: str | None, default_minutes: int) -> tuple[int, datetime | None]:
    stored = _stored(value_json)
    revoked = stored.get(REVOKED_KEY)
    return (int(stored.get(DELAY_KEY, default_minutes)),
            datetime.fromisoformat(revoked) if revoked else None)


def next_value(value_json: str | None, settings: dict, default_minutes: int) -> str:
    """What to store for new settings, given what is stored now."""
    old, revoked = read_policy(value_json, default_minutes)
    if old > 0 and settings[DELAY_KEY] != old:
        expired = datetime.now(UTC) - timedelta(minutes=old)
        revoked = max(revoked, expired) if revoked else expired
    value = dict(settings)
    if revoked:
        value[REVOKED_KEY] = revoked.isoformat()
    return json.dumps(value, ensure_ascii=False, sort_keys=True)
