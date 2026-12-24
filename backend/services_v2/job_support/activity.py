"""Which jobs change without their owner doing anything: the pages poll faster then."""

from datetime import UTC, datetime, timedelta

# The provider or a worker is moving these.
PROGRESSING = ("queued", "waiting", "starting", "running", "started", "source_added",
               "downloading", "downloaded", "sending", "cancel_requested")
DESTINATION_PROGRESSING = ("queued", "sending", "downloading", "cancel_requested")
# These move only if something picks them up soon; after a while they wait for the user.
PICKED_UP = ("created", "waiting_files_selection", "partially_ready")
TO_SEND = ("ready", "completed", "partially_ready")
SENDING_OVER = ("sent", "failed", "cancelled")
RECENT = timedelta(minutes=10)


def recent_since(now: datetime | None = None) -> str:
    return ((now or datetime.now(UTC)) - RECENT).isoformat()
