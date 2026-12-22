#!/usr/bin/env python3
"""Make one notification event due now, in the database of the instance under test.

The dispatcher waits 5, 10, 15 then 20 minutes between attempts. This moves the
clock for a single event instead of waiting. The database must be named in the
environment: no .env file is read and there is no default.

Usage: advance_notification_retry.py <event_id>
"""

import os
import sys
from datetime import UTC, datetime, timedelta


def main(event_id: str) -> None:
    due = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
    backend = os.environ.get("V2_DATABASE_BACKEND", "")
    query = "UPDATE notification_events SET next_retry_at = {0} WHERE id = {0} AND status = 'retrying'"

    if backend == "sqlite" and os.environ.get("V2_SQLITE_PATH"):
        import sqlite3

        path = os.environ["V2_SQLITE_PATH"]
        if not os.path.isfile(path):
            sys.exit(f"SQLite database not found: {path}")
        with sqlite3.connect(path) as conn:
            updated = conn.execute(query.format("?"), (due, event_id)).rowcount
    elif backend == "postgres" and os.environ.get("V2_POSTGRES_DSN"):
        import psycopg

        with psycopg.connect(os.environ["V2_POSTGRES_DSN"]) as conn:
            updated = conn.execute(query.format("%s"), (due, event_id)).rowcount
    else:
        sys.exit("Set V2_DATABASE_BACKEND with V2_SQLITE_PATH or V2_POSTGRES_DSN, "
                 "or run with RUNTIME_RETRY_REAL_WAIT=1.")

    if updated != 1:
        sys.exit(f"Expected to reschedule exactly one retrying event, got {updated}.")


if __name__ == "__main__":
    main(sys.argv[1])
