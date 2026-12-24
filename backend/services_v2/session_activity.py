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


def policy_of(app_settings) -> tuple[int, datetime | None]:
    return app_settings.get_session_policy() if app_settings else (DEFAULT_MINUTES, None)


def expired_under(policy, idle: timedelta, now: datetime) -> bool:
    minutes, revoked_before = policy
    if idle == timedelta.max:  # unreadable dates
        return minutes > 0
    # Expired under an earlier delay: a longer one does not bring it back.
    if revoked_before and now - idle < revoked_before:
        return True
    return minutes > 0 and idle > timedelta(minutes=minutes)


def is_expired(idle: timedelta, now: datetime, app_settings) -> bool:
    return idle > MIN_DELAY and expired_under(policy_of(app_settings), idle, now)


def deactivate_expired(token_repo, app_settings) -> None:
    """After a change of delay, closes at once the sessions it leaves expired."""
    now, policy = datetime.now(UTC), policy_of(app_settings)
    for token in token_repo.list_active():
        idle = idle_for(token, now)
        if idle > MIN_DELAY and expired_under(policy, idle, now):
            token_repo.deactivate(token.user_id, token.id)


def record(token_repo, token, idle: timedelta, now: datetime) -> None:
    if idle >= TOUCH_EVERY:
        token_repo.touch(token.id, now.isoformat())
