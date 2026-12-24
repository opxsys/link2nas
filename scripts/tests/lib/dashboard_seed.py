"""Dates a few jobs of each account around local midnights, for the Dashboard counters."""
import json
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo

from guard import BACKEND, STATE

from backend.repositories.factory import build_repositories
from config import Settings

# Keep in step with DAYS in jobs_ui_dashboard.mjs.
DAYS = [("Europe/Paris", date(2026, 3, 29)), ("Europe/Paris", date(2026, 10, 25)),
        ("America/Santiago", date(2026, 9, 6)), ("America/Havana", date(2026, 11, 1)),
        ("Asia/Kolkata", date(2026, 1, 1)), ("Pacific/Kiritimati", date(2026, 12, 31))]


def stamps():
    for zone, day in DAYS:
        for edge in (day, day + timedelta(days=1)):
            start = datetime.combine(edge, time(), ZoneInfo(zone)).astimezone(UTC)
            for delta in (-1, 0, 1):
                yield (start + timedelta(seconds=delta)).isoformat()
    now = datetime.now(UTC)
    for step in range(4):
        yield (now - timedelta(milliseconds=step + 1)).isoformat()


def main():
    jobs = build_repositories(Settings()).job_repository
    p = "%s" if BACKEND == "postgres" else "?"
    with open(STATE, encoding="utf-8") as handle:
        state = json.load(handle)
    for user in state.values():
        with jobs.db.connect() as conn:
            ids = [r["id"] for r in conn.execute(
                f"SELECT id FROM jobs WHERE user_id = {p} AND id <> {p} ORDER BY created_at",
                (user["user"], user["job"])).fetchall()]
            for stamp in stamps():
                conn.execute(f"UPDATE jobs SET status = 'completed', completed_at = {p} WHERE id = {p}",
                             (stamp, ids.pop(0)))
                conn.execute(f"UPDATE jobs SET status = 'failed', updated_at = {p} WHERE id = {p}",
                             (stamp, ids.pop(0)))
            conn.commit()


main()
