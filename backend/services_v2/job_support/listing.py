def matching_statuses(stored: list[str], wanted: str) -> list[str]:
    """The stored statuses a status filter selects, ignoring case and outer spaces.

    Done here rather than in SQL: LOWER() and TRIM() differ between SQLite,
    PostgreSQL and Python.
    """
    wanted = str(wanted).strip().lower()
    return [status for status in stored if str(status or "").strip().lower() == wanted]
