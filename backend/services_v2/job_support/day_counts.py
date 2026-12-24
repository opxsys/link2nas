"""Jobs finished during the viewer's day, given as two instants."""

from datetime import UTC, datetime


class DayBoundsError(ValueError):
    pass


def _instant(args, name: str) -> str:
    """The instant as the database writes it, so that text order is time order."""
    value = str(args.get(name) or "")
    try:
        instant = datetime.fromisoformat(value[:40])
        if instant.tzinfo is None:
            raise ValueError
        return instant.astimezone(UTC).isoformat()
    except (ValueError, OverflowError):
        raise DayBoundsError(f"{name} must be an ISO 8601 date and time with its offset") from None


def parse_day_bounds(args) -> tuple[str, str]:
    since, until = _instant(args, "since"), _instant(args, "until")
    if since >= until:
        raise DayBoundsError("until must be after since")
    return since, until
