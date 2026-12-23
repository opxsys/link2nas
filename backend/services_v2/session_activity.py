"""Ends a session left without user activity for longer than the configured delay.

The web interface says who it is, and none of its requests counts as activity:
it reports the user's gestures to POST /api/v2/auth/activity instead. Any other
client is active whenever it calls.
"""
from datetime import UTC, datetime, timedelta

WEB_CLIENT_HEADER = "X-Link2NAS-Client"
# The lower bound of the setting: below it, there is no need to read the setting.
MIN_DELAY = timedelta(minutes=5)
# A session is written at most this often.
TOUCH_EVERY = timedelta(seconds=30)
DEFAULT_MINUTES = 30


def idle_for(token, now: datetime) -> timedelta:
    # No value: a token created since, or by an older version after a rollback.
    raw = getattr(token, "last_activity_at", None) or token.created_at
    try:
        last = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return timedelta.max
    return now - (last if last.tzinfo else last.replace(tzinfo=UTC))


def is_expired(idle: timedelta, app_settings) -> bool:
    if idle <= MIN_DELAY:
        return False
    minutes = app_settings.get_session_inactivity_minutes() if app_settings else DEFAULT_MINUTES
    return idle > timedelta(minutes=minutes)


def record(token_repo, token, idle: timedelta, now: datetime) -> None:
    if idle >= TOUCH_EVERY:
        token_repo.touch(token.id, now.isoformat())
