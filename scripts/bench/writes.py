"""Cost of the job writes, through the repository, on the user with the most jobs."""
import json
import statistics
import time
import uuid

from guard import STATE, record

from backend.repositories.factory import build_repositories
from config import Settings

ROUNDS = 300


def main():
    jobs = build_repositories(Settings()).job_repository
    with open(STATE, encoding="utf-8") as handle:
        state = json.load(handle)
    size = max(state, key=int)
    existing = jobs.list_for_user(state[size]["user"])[:ROUNDS]

    def refresh(job, number):
        payload = json.loads(job.provider_payload_json)
        payload["progress"] = number
        job.provider_payload_json = json.dumps(payload)
        job.updated_at = f"2027-01-01T00:00:00.{number:06d}+00:00"
        jobs.update_refresh_state(job)

    def destination(job, number):
        job.destination_progress = number % 100
        jobs.update_destination_state(job)

    def create(job, _number):
        job.id = str(uuid.uuid4())
        jobs.create(job)

    for name, operation in (("refresh", refresh), ("refresh-unchanged", lambda j, _n: jobs.update_refresh_state(j)),
                            ("destination-progress", destination), ("create", create)):
        samples = []
        for number, job in enumerate(existing):
            start = time.perf_counter()
            operation(job, number)
            samples.append(time.perf_counter() - start)
        record("writes", size=int(size), call=name, rounds=len(samples),
               median_ms=round(statistics.median(samples) * 1000, 2),
               p95_ms=round(sorted(samples)[int(len(samples) * 0.95)] * 1000, 2))
    measure_startup(jobs, sum(map(int, state)))


def measure_startup(jobs, total):
    """A start that fills every row's list columns, then one with nothing to fill."""
    with jobs.db.connect() as conn:
        columns = "PRAGMA table_info(jobs)" if jobs.placeholder == "?" else None
        if columns and "derived_version" not in {row[1] for row in conn.execute(columns)}:
            return  # a revision without the columns
        if not columns and not conn.execute("SELECT 1 FROM information_schema.columns WHERE table_name = 'jobs' "
                                            "AND column_name = 'derived_version'").fetchone():
            return
        conn.execute("UPDATE jobs SET derived_version = NULL")
    for name in ("first-start-fill", "start"):
        start = time.perf_counter()
        build_repositories(Settings())
        record("startup", size=total, call=name, median_ms=round((time.perf_counter() - start) * 1000, 1))


main()
