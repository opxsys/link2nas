"""The paginated job list and its derived columns, for both job repositories.

Every statement filters on user_id and passes values as parameters; only
constants from this module are placed in the SQL text.
"""

from backend.services_v2.job_support.activity import (
    DESTINATION_PROGRESSING, PICKED_UP, PROGRESSING, SENDING_OVER, TO_SEND,
)
from backend.services_v2.job_support.list_fields import derive_list_fields

# The labels the interface shows and filters on.
PROVIDER_LABEL = "COALESCE(NULLIF(provider_profile_name, ''), NULLIF(provider_name, ''), '')"
DESTINATION_LABEL = "COALESCE(NULLIF(destination_profile_name, ''), NULLIF(destination_name, ''), 'links-only')"

# Every order ends with the id, so that pages never overlap. {d} is ASC or DESC.
SORT_ORDERS = {
    "created_at": "created_at {d}, id {d}",
    "updated_at": "updated_at {d}, id {d}",
    "name": "search_name {d}, id {d}",
    "size": "total_size IS NULL, total_size {d}, id {d}",
    "status": "status {d}, id {d}",
}

PAGE_COLUMNS = (
    "id, source_type, status, provider_name, provider_profile_name, destination_name, "
    "destination_profile_name, destination_status, destination_progress, created_at, updated_at, "
    "display_name, total_size, files_count, provider_payload_json"
)

# Bumped with a migration that empties derived_version, if the derivation changes.
DERIVED_VERSION = 1


def write_list_fields(conn, placeholder: str, row) -> None:
    fields = derive_list_fields(
        job_id=row["id"], source_type=row["source_type"], source_value=row["source_value"],
        provider_payload_json=row["provider_payload_json"], output_links_json=row["output_links_json"],
    )
    p = placeholder
    conn.execute(
        f"UPDATE jobs SET display_name = {p}, search_name = {p}, total_size = {p}, "
        f"files_count = {p}, derived_version = {DERIVED_VERSION} WHERE id = {p}",
        (*fields, row["id"]),
    )


SOURCE_COLUMNS = "id, source_type, source_value, provider_payload_json, output_links_json"


class JobListMixin:
    placeholder: str
    # Function returning the 1-based position of a substring: no wildcard to escape.
    position_function: str

    def _refresh_list_fields(self, conn, job_id: str) -> None:
        """Call after writing a source column, in the same transaction.

        A database trigger empties derived_version when a source changes, so
        this does nothing when the write left the sources as they were.
        """
        row = conn.execute(
            f"SELECT {SOURCE_COLUMNS} FROM jobs WHERE id = {self.placeholder} AND derived_version IS NULL",
            (job_id,),
        ).fetchone()
        if row is not None:
            write_list_fields(conn, self.placeholder, row)

    def _list_condition(self, user_id: str, search: str) -> tuple[str, list]:
        condition, params = f"user_id = {self.placeholder}", [user_id]
        if search:
            condition += f" AND {self.position_function}(search_name, {self.placeholder}) > 0"
            params.append(search)
        return condition, params

    def group_for_list(self, user_id: str, search: str) -> list[tuple[str, str, str, int]]:
        """(status, provider label, destination label, count) of the jobs matching the search."""
        condition, params = self._list_condition(user_id, search)
        with self.db.connect() as conn:
            rows = conn.execute(
                f"SELECT status, {PROVIDER_LABEL} AS provider, {DESTINATION_LABEL} AS destination, "
                f"COUNT(*) AS total FROM jobs WHERE {condition} GROUP BY 1, 2, 3",
                params,
            ).fetchall()
        return [(r["status"], r["provider"], r["destination"], r["total"]) for r in rows]

    def page_for_list(self, user_id: str, search: str, *, statuses: list[str] | None, provider: str,
                      destination: str, sort: str, descending: bool, limit: int, offset: int) -> list[dict]:
        condition, params = self._list_condition(user_id, search)
        if statuses is not None:
            if not statuses:
                return []
            condition += f" AND status IN ({', '.join([self.placeholder] * len(statuses))})"
            params += statuses
        for label, wanted in ((PROVIDER_LABEL, provider), (DESTINATION_LABEL, destination)):
            if wanted:
                condition += f" AND {label} = {self.placeholder}"
                params.append(wanted)
        order = SORT_ORDERS[sort].format(d="DESC" if descending else "ASC")

        with self.db.connect() as conn:
            rows = conn.execute(
                f"SELECT {PAGE_COLUMNS} FROM jobs WHERE {condition} ORDER BY {order} "
                f"LIMIT {self.placeholder} OFFSET {self.placeholder}",
                [*params, limit, offset],
            ).fetchall()
        return [dict(row) for row in rows]

    def count_finished_between(self, user_id: str, since: str, until: str) -> tuple[int, int]:
        """(jobs completed, jobs failed) from `since` included to `until` excluded.

        A failed job has no failure date: its last update stands for it.
        """
        p = self.placeholder
        collate = ' COLLATE "C"' if p == "%s" else ""  # plain byte order on PostgreSQL
        sql = (
            f"SELECT (SELECT COUNT(*) FROM jobs WHERE user_id = {p} "
            f"AND completed_at{collate} >= {p} AND completed_at{collate} < {p}) AS completed, "
            f"(SELECT COUNT(*) FROM jobs WHERE user_id = {p} AND status = 'failed' "
            f"AND updated_at{collate} >= {p} AND updated_at{collate} < {p}) AS failed"
        )
        with self.db.connect() as conn:
            row = conn.execute(sql, (user_id, since, until, user_id, since, until)).fetchone()
        return int(row["completed"]), int(row["failed"])

    def has_active_jobs(self, user_id: str, recent_since: str) -> bool:
        """Whether any job of the user is expected to change by itself."""
        p = self.placeholder
        collate = ' COLLATE "C"' if p == "%s" else ""

        def any_of(values):
            return ", ".join([p] * len(values))

        # The values are constants of the application; they are bound all the same.
        sql = (
            f"SELECT EXISTS(SELECT 1 FROM jobs WHERE user_id = {p} AND ("
            f"status IN ({any_of(PROGRESSING)}) "
            f"OR destination_status IN ({any_of(DESTINATION_PROGRESSING)}) "
            f"OR (updated_at{collate} >= {p} AND (status IN ({any_of(PICKED_UP)}) "
            f"OR (send_to_destination <> {p} AND sent_to_destination = {p} AND status IN ({any_of(TO_SEND)}) "
            f"AND COALESCE(destination_status, '') NOT IN ({any_of(SENDING_OVER)})))))) AS active"
        )
        off = False if p == "%s" else 0
        values = (user_id, *PROGRESSING, *DESTINATION_PROGRESSING, recent_since,
                  *PICKED_UP, off, off, *TO_SEND, *SENDING_OVER)
        with self.db.connect() as conn:
            return bool(conn.execute(sql, values).fetchone()["active"])

