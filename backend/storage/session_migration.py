"""Adds api_tokens.last_activity_at, safe to run from several processes at once."""
from datetime import UTC, datetime

# Any constant shared by all processes of an installation, distinct from the others.
PG_LOCK = 4_815_162_343
# Sessions already open at the upgrade get a full delay, once.
OPEN_SESSIONS = "UPDATE api_tokens SET last_activity_at = {} WHERE is_active = {}"


def migrate_sqlite(database) -> None:
    conn = database.connect()
    try:
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.execute("BEGIN IMMEDIATE")
        with conn:
            existing = {row[1] for row in conn.execute("PRAGMA table_info(api_tokens)").fetchall()}
            if "last_activity_at" not in existing:
                conn.execute("ALTER TABLE api_tokens ADD COLUMN last_activity_at TEXT DEFAULT NULL")
                conn.execute(OPEN_SESSIONS.format("?", 1), (datetime.now(UTC).isoformat(),))
    finally:
        conn.close()


def migrate_postgres(database) -> None:
    with database.connect() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (PG_LOCK,))
        existing = conn.execute(
            "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() "
            "AND table_name = 'api_tokens' AND column_name = 'last_activity_at'").fetchone()
        if not existing:
            conn.execute("ALTER TABLE api_tokens ADD COLUMN last_activity_at TEXT DEFAULT NULL")
            conn.execute(OPEN_SESSIONS.format("%s", "TRUE"), (datetime.now(UTC).isoformat(),))
