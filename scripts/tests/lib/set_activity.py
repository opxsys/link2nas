"""Makes an account of the throwaway instance busy or at rest: python set_activity.py <user> busy|rest."""
import sys

from guard import BACKEND

from backend.repositories.factory import build_repositories
from config import Settings


def main(user_id: str, state: str) -> None:
    jobs = build_repositories(Settings()).job_repository
    p = "%s" if BACKEND == "postgres" else "?"
    off = "FALSE" if BACKEND == "postgres" else "0"
    with jobs.db.connect() as conn:
        conn.execute(
            f"UPDATE jobs SET status = 'completed', destination_status = NULL, send_to_destination = {off} "
            f"WHERE user_id = {p}", (user_id,))
        if state == "busy":
            conn.execute(
                f"UPDATE jobs SET status = 'downloading' WHERE id = "
                f"(SELECT id FROM jobs WHERE user_id = {p} ORDER BY created_at DESC LIMIT 1)", (user_id,))
        conn.commit()


main(*sys.argv[1:3])
