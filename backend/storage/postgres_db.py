import psycopg
from psycopg.rows import dict_row

from backend.storage import session_migration
from backend.storage.job_list_migration import migrate_postgres


class PostgresDatabase:
    def __init__(self, dsn: str):
        if not dsn:
            raise ValueError("V2_POSTGRES_DSN is required")
        self.dsn = dsn

    def connect(self):
        return psycopg.connect(
            self.dsn,
            row_factory=dict_row,
        )

    def init_schema(self, schema_path: str):
        with self.connect() as conn:
            with conn.cursor() as cur:
                with open(schema_path, "r", encoding="utf-8") as f:
                    cur.execute(f.read())
            conn.commit()

        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "ALTER TABLE jobs ADD COLUMN IF NOT EXISTS provider_error_fingerprint TEXT DEFAULT NULL"
                )
            conn.commit()

        session_migration.migrate_postgres(self)
        migrate_postgres(self)
