"""Adds and fills the job list columns. Runs at every start of every process.

Additive only, so the previous release keeps working on the migrated database:
it ignores the columns, and the trigger marks the rows it writes as stale
(derived_version IS NULL) for the next start to fill. Safe when several
processes start together, and resumable: each batch is committed on its own.
"""

import logging

from backend.repositories.job_list_mixin import SOURCE_COLUMNS, write_list_fields

logger = logging.getLogger(__name__)

BATCH = 500
COLUMNS = (
    ("display_name", "TEXT"),
    ("search_name", "TEXT"),
    ("total_size", "BIGINT"),
    ("files_count", "INTEGER"),
    ("derived_version", "INTEGER"),
)
SOURCES = ("source_type", "source_value", "provider_payload_json", "output_links_json")
INDEXES = (
    # Lets every start find the rows to fill without reading the table.
    "CREATE INDEX IF NOT EXISTS idx_jobs_stale_list_fields ON jobs(id) WHERE derived_version IS NULL",
)
# Any constant shared by all processes of an installation.
PG_LOCK = 4_815_162_342


def _fill(begin_batch, placeholder: str) -> int:
    """begin_batch() yields a connection holding an exclusive lock until it closes."""
    filled = 0
    while True:
        with begin_batch() as conn:
            rows = conn.execute(
                f"SELECT {SOURCE_COLUMNS} FROM jobs WHERE derived_version IS NULL LIMIT {BATCH}"
            ).fetchall()
            for row in rows:
                write_list_fields(conn, placeholder, row)
        filled += len(rows)
        if len(rows) < BATCH:
            break
    if filled:
        logger.info("Job list columns filled for %s jobs", filled)
    return filled


def migrate_sqlite(database) -> int:
    from contextlib import contextmanager

    @contextmanager
    def locked():
        conn = database.connect()
        try:
            conn.execute("PRAGMA busy_timeout = 30000")
            conn.execute("BEGIN IMMEDIATE")
            with conn:
                yield conn
        finally:
            conn.close()

    with locked() as conn:
        existing = {row[1] for row in conn.execute("PRAGMA table_info(jobs)").fetchall()}
        for name, kind in COLUMNS:
            if name not in existing:
                conn.execute(f"ALTER TABLE jobs ADD COLUMN {name} {kind}")
        changed = " OR ".join(f"OLD.{c} IS NOT NEW.{c}" for c in SOURCES)
        conn.execute(
            f"CREATE TRIGGER IF NOT EXISTS trg_jobs_list_fields_stale "
            f"AFTER UPDATE OF {', '.join(SOURCES)} ON jobs WHEN {changed} "
            f"BEGIN UPDATE jobs SET derived_version = NULL WHERE id = NEW.id; END"
        )
        for statement in INDEXES:
            conn.execute(statement)

    return _fill(locked, "?")


def migrate_postgres(database) -> int:
    from contextlib import contextmanager

    @contextmanager
    def locked():
        with database.connect() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (PG_LOCK,))
            yield conn

    with locked() as conn:
        # ALTER TABLE locks the table even when there is nothing to add.
        existing = {row["column_name"] for row in conn.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = 'jobs'").fetchall()}
        for name, kind in COLUMNS:
            if name not in existing:
                conn.execute(f"ALTER TABLE jobs ADD COLUMN {name} {kind}")
        has_trigger = conn.execute(
            "SELECT 1 FROM pg_trigger WHERE tgname = 'trg_jobs_list_fields_stale' "
            "AND tgrelid = 'jobs'::regclass").fetchone()
        if not has_trigger:
            changed = " OR ".join(f"OLD.{c} IS DISTINCT FROM NEW.{c}" for c in SOURCES)
            conn.execute(
                "CREATE OR REPLACE FUNCTION jobs_list_fields_stale() RETURNS trigger AS "
                "$$ BEGIN NEW.derived_version := NULL; RETURN NEW; END $$ LANGUAGE plpgsql")
            conn.execute(
                f"CREATE TRIGGER trg_jobs_list_fields_stale BEFORE UPDATE OF {', '.join(SOURCES)} "
                f"ON jobs FOR EACH ROW WHEN ({changed}) EXECUTE FUNCTION jobs_list_fields_stale()")
        for statement in INDEXES:
            conn.execute(statement)

    return _fill(locked, "%s")
