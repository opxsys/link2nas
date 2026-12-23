from backend.models.job import Job, StatusSummary
from backend.repositories.job_list_mixin import JobListMixin


class JobRepository(JobListMixin):
    placeholder = "?"
    position_function = "instr"

    def __init__(self, db):
        self.db = db

    def create(self, job: Job) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO jobs (
                    id, user_id,
                    source_type, source_value,
                    status,
                    provider_config_id, provider_name, provider_profile_name,
                    provider_resource_id, provider_status, provider_payload_json,
                    destination_config_id, destination_name, destination_profile_name,
                    output_mode, output_links_json, unrestricted_at,
                    error_message,
                    created_at, updated_at, started_at, completed_at, cancelled_at,
                    send_to_destination, sent_to_destination, sent_to_destination_at,
                    destination_status, destination_message, destination_message_key,
                    destination_message_params, destination_last_attempt, destination_path, destination_progress
                )
                VALUES (
                    ?, ?,
                    ?, ?,
                    ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?,
                    ?, ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?, ?
                )
                """,
                (
                    job.id,
                    job.user_id,
                    job.source_type,
                    job.source_value,
                    job.status,
                    job.provider_config_id,
                    job.provider_name,
                    job.provider_profile_name,
                    job.provider_resource_id,
                    job.provider_status,
                    job.provider_payload_json,
                    job.destination_config_id,
                    job.destination_name,
                    job.destination_profile_name,
                    job.output_mode,
                    job.output_links_json,
                    job.unrestricted_at,
                    job.error_message,
                    job.created_at,
                    job.updated_at,
                    job.started_at,
                    job.completed_at,
                    job.cancelled_at,
                    1 if job.send_to_destination else 0,
                    1 if job.sent_to_destination else 0,
                    job.sent_to_destination_at,
                    job.destination_status,
                    job.destination_message,
                    job.destination_message_key,
                    job.destination_message_params,
                    job.destination_last_attempt,
                    job.destination_path,
                    job.destination_progress,
                ),
            )
            self._refresh_list_fields(conn, job.id)

    def get_by_id(self, user_id: str, job_id: str) -> Job | None:
        with self.db.connect() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM jobs
                WHERE id = ? AND user_id = ?
                """,
                (job_id, user_id),
            ).fetchone()

        return self._map_row(row) if row else None

    def list_for_user(self, user_id: str, statuses: list[str] | None = None) -> list[Job]:
        """The user's jobs, newest first; only those stored with one of `statuses` if given."""
        condition, params = "user_id = ?", [user_id]
        if statuses is not None:
            if not statuses:
                return []
            condition += f" AND status IN ({", ".join("?" * len(statuses))})"
            params += statuses

        with self.db.connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM jobs WHERE {condition} ORDER BY created_at DESC, id DESC",
                params,
            ).fetchall()

        return [self._map_row(row) for row in rows]

    def summarize_for_user(self, user_id: str) -> list[StatusSummary]:
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT status,
                       COUNT(*) AS total,
                       SUM(CASE WHEN send_to_destination <> 0 AND sent_to_destination = 0 THEN 1 ELSE 0 END) AS destination_pending
                FROM jobs
                WHERE user_id = ?
                GROUP BY status
                """,
                (user_id,),
            ).fetchall()

        return [StatusSummary(row["status"], row["total"], row["destination_pending"]) for row in rows]

    def list_queued_for_destination(self) -> list[Job]:
        with self.db.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jobs WHERE destination_status = 'queued' ORDER BY updated_at ASC"
            ).fetchall()

        return [self._map_row(row) for row in rows]

    def list_runnable_for_scheduler(self) -> list[Job]:
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM jobs
                WHERE status IN (
                    'started',
                    'source_added',
                    'downloading',
                    'waiting_files_selection',
                    'downloaded',
                    'ready',
                    'partially_ready'
                )
                AND (
                    destination_status IS NULL
                    OR destination_status NOT IN ('queued', 'sending', 'downloading', 'cancel_requested')
                )
                ORDER BY updated_at ASC
                """
            ).fetchall()

        return [self._map_row(row) for row in rows]

    def get_existing_by_source(
        self,
        user_id: str,
        source_type: str,
        source_value: str,
        provider_config_id: str | None = None,
        provider_name: str | None = None,
    ) -> Job | None:
        if provider_config_id:
            sql = """
                SELECT *
                FROM jobs
                WHERE user_id = ?
                  AND source_type = ?
                  AND source_value = ?
                  AND provider_config_id = ?
                ORDER BY created_at DESC
                LIMIT 1
            """
            params = (user_id, source_type, source_value, provider_config_id)

        elif provider_name:
            # Temporary V2 compatibility fallback.
            sql = """
                SELECT *
                FROM jobs
                WHERE user_id = ?
                  AND source_type = ?
                  AND source_value = ?
                  AND provider_name = ?
                ORDER BY created_at DESC
                LIMIT 1
            """
            params = (user_id, source_type, source_value, provider_name)

        else:
            sql = """
                SELECT *
                FROM jobs
                WHERE user_id = ?
                  AND source_type = ?
                  AND source_value = ?
                  AND provider_config_id IS NULL
                  AND provider_name IS NULL
                ORDER BY created_at DESC
                LIMIT 1
            """
            params = (user_id, source_type, source_value)

        with self.db.connect() as conn:
            row = conn.execute(sql, params).fetchone()

        return self._map_row(row) if row else None

    def _row_get(self, row, key, default=None):
        return row[key] if key in row.keys() else default

    def _map_row(self, row) -> Job:
        return Job(
            id=row["id"],
            user_id=row["user_id"],
            source_type=row["source_type"],
            source_value=row["source_value"],
            status=row["status"],
            provider_config_id=self._row_get(row, "provider_config_id"),
            provider_name=row["provider_name"],
            provider_profile_name=self._row_get(row, "provider_profile_name"),
            provider_resource_id=row["provider_resource_id"],
            provider_status=row["provider_status"],
            provider_payload_json=row["provider_payload_json"],
            provider_error_fingerprint=self._row_get(row, "provider_error_fingerprint"),
            destination_config_id=self._row_get(row, "destination_config_id"),
            destination_name=row["destination_name"],
            destination_profile_name=self._row_get(row, "destination_profile_name"),
            output_mode=row["output_mode"],
            output_links_json=row["output_links_json"],
            unrestricted_at=row["unrestricted_at"],
            error_message=row["error_message"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            started_at=row["started_at"],
            completed_at=row["completed_at"],
            cancelled_at=row["cancelled_at"],
            send_to_destination=bool(row["send_to_destination"]),
            sent_to_destination=bool(row["sent_to_destination"]),
            sent_to_destination_at=row["sent_to_destination_at"],
            destination_status=row["destination_status"],
            destination_message=row["destination_message"],
            destination_message_key=row["destination_message_key"],
            destination_message_params=row["destination_message_params"],
            destination_last_attempt=row["destination_last_attempt"],
            destination_path=row["destination_path"],
            destination_progress=self._row_get(row, "destination_progress", 0),
        )

    def update_provider_state(self, job: Job) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE jobs
                SET status = ?,
                    provider_config_id = ?,
                    provider_name = ?,
                    provider_profile_name = ?,
                    provider_resource_id = ?,
                    provider_status = ?,
                    provider_payload_json = ?,
                    error_message = ?,
                    updated_at = ?,
                    started_at = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    job.status,
                    job.provider_config_id,
                    job.provider_name,
                    job.provider_profile_name,
                    job.provider_resource_id,
                    job.provider_status,
                    job.provider_payload_json,
                    job.error_message,
                    job.updated_at,
                    job.started_at,
                    job.id,
                    job.user_id,
                ),
            )
            self._refresh_list_fields(conn, job.id)

    def update_refresh_state(self, job: Job) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE jobs
                SET status = ?,
                    provider_status = ?,
                    provider_payload_json = ?,
                    provider_error_fingerprint = ?,
                    error_message = ?,
                    updated_at = ?,
                    completed_at = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    job.status,
                    job.provider_status,
                    job.provider_payload_json,
                    job.provider_error_fingerprint,
                    job.error_message,
                    job.updated_at,
                    job.completed_at,
                    job.id,
                    job.user_id,
                ),
            )
            self._refresh_list_fields(conn, job.id)

    def record_provider_failure(self, job: Job, fingerprint: str, *, terminal: bool) -> tuple[bool, bool]:
        """Atomically record a provider failure; return (job_exists, first_occurrence)."""
        with self.db.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT provider_error_fingerprint FROM jobs WHERE id = ? AND user_id = ?",
                (job.id, job.user_id),
            ).fetchone()
            if row is None:
                return False, False
            first = row["provider_error_fingerprint"] != fingerprint
            if terminal:
                conn.execute(
                    """UPDATE jobs SET status = 'failed', provider_status = 'failed',
                       error_message = ?, provider_error_fingerprint = ?, updated_at = ?, completed_at = ?
                       WHERE id = ? AND user_id = ?""",
                    (job.error_message, fingerprint, job.updated_at, job.completed_at, job.id, job.user_id),
                )
            elif first:
                conn.execute(
                    "UPDATE jobs SET provider_error_fingerprint = ?, error_message = ?, updated_at = ? WHERE id = ? AND user_id = ?",
                    (fingerprint, job.error_message, job.updated_at, job.id, job.user_id),
                )
            return True, first

    def update_after_select_files(self, job: Job) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE jobs
                SET status = ?,
                    provider_status = ?,
                    provider_payload_json = ?,
                    provider_error_fingerprint = ?,
                    error_message = ?,
                    updated_at = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    job.status,
                    job.provider_status,
                    job.provider_payload_json,
                    job.provider_error_fingerprint,
                    job.error_message,
                    job.updated_at,
                    job.id,
                    job.user_id,
                ),
            )
            self._refresh_list_fields(conn, job.id)

    def update_unrestrict_state(self, job: Job) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE jobs
                SET status = ?,
                    output_mode = ?,
                    output_links_json = ?,
                    unrestricted_at = ?,
                    provider_error_fingerprint = ?,
                    error_message = ?,
                    updated_at = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    job.status,
                    job.output_mode,
                    job.output_links_json,
                    job.unrestricted_at,
                    job.provider_error_fingerprint,
                    job.error_message,
                    job.updated_at,
                    job.id,
                    job.user_id,
                ),
            )
            self._refresh_list_fields(conn, job.id)

    def update_destination_state(self, job: Job) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE jobs
                SET status = ?,
                    destination_config_id = ?,
                    destination_name = ?,
                    destination_profile_name = ?,
                    send_to_destination = ?,
                    sent_to_destination = ?,
                    sent_to_destination_at = ?,
                    destination_status = ?,
                    destination_message = ?,
                    destination_message_key = ?,
                    destination_message_params = ?,
                    destination_last_attempt = ?,
                    destination_path = ?,
                    destination_progress = ?,
                    error_message = ?,
                    updated_at = ?,
                    completed_at = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    job.status,
                    job.destination_config_id,
                    job.destination_name,
                    job.destination_profile_name,
                    1 if job.send_to_destination else 0,
                    1 if job.sent_to_destination else 0,
                    job.sent_to_destination_at,
                    job.destination_status,
                    job.destination_message,
                    job.destination_message_key,
                    job.destination_message_params,
                    job.destination_last_attempt,
                    job.destination_path,
                    job.destination_progress,
                    job.error_message,
                    job.updated_at,
                    job.completed_at,
                    job.id,
                    job.user_id,
                ),
            )

    def update_full_reset(self, job: Job) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE jobs
                SET status = ?,
                    provider_resource_id = ?,
                    provider_status = ?,
                    provider_payload_json = ?,
                    provider_error_fingerprint = ?,
                    output_mode = ?,
                    output_links_json = ?,
                    unrestricted_at = ?,
                    error_message = ?,
                    started_at = ?,
                    completed_at = ?,
                    cancelled_at = ?,
                    sent_to_destination = ?,
                    sent_to_destination_at = ?,
                    destination_status = ?,
                    destination_message = ?,
                    destination_message_key = ?,
                    destination_message_params = ?,
                    destination_last_attempt = ?,
                    destination_path = ?,
                    destination_progress = ?,
                    updated_at = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    job.status,
                    job.provider_resource_id,
                    job.provider_status,
                    job.provider_payload_json,
                    job.provider_error_fingerprint,
                    job.output_mode,
                    job.output_links_json,
                    job.unrestricted_at,
                    job.error_message,
                    job.started_at,
                    job.completed_at,
                    job.cancelled_at,
                    1 if job.sent_to_destination else 0,
                    job.sent_to_destination_at,
                    job.destination_status,
                    job.destination_message,
                    job.destination_message_key,
                    job.destination_message_params,
                    job.destination_last_attempt,
                    job.destination_path,
                    job.destination_progress,
                    job.updated_at,
                    job.id,
                    job.user_id,
                ),
            )
            self._refresh_list_fields(conn, job.id)

    def update_status_state(self, job: Job) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                UPDATE jobs
                SET status = ?,
                    error_message = ?,
                    updated_at = ?,
                    completed_at = ?,
                    cancelled_at = ?
                WHERE id = ? AND user_id = ?
                """,
                (
                    job.status,
                    job.error_message,
                    job.updated_at,
                    job.completed_at,
                    job.cancelled_at,
                    job.id,
                    job.user_id,
                ),
            )

    def delete(self, user_id: str, job_id: str) -> None:
        with self.db.connect() as conn:
            conn.execute(
                """
                DELETE FROM jobs
                WHERE id = ? AND user_id = ?
                """,
                (job_id, user_id),
            )

    def cleanup_by_status_before(self, status: str, cutoff_iso: str) -> int:
        with self.db.connect() as conn:
            cursor = conn.execute(
                """
                DELETE FROM jobs
                WHERE status = ?
                  AND COALESCE(completed_at, cancelled_at, updated_at, created_at) <= ?
                """,
                (status, cutoff_iso),
            )

            return int(cursor.rowcount or 0)
