"""Refuse to run outside the throwaway instance created by run.sh."""
import json
import os
import re
import sys

work = os.environ.get("BENCH_WORK", "")
base = os.environ.get("BASE_URL", "")
database = os.environ.get("V2_SQLITE_PATH", "")

if (not work or not database.startswith(work + os.sep)
        or not re.fullmatch(r"http://127\.0\.0\.1:(?!5000$)\d+", base)
        or os.path.exists(".env")):
    sys.exit("[KO] Start the benchmarks with scripts/bench/run.sh")

BACKEND = os.environ["V2_DATABASE_BACKEND"]
STATE = os.environ["BENCH_STATE"]

# Variants of GET /api/v2/jobs/page; skipped on revisions without the endpoint.
PAGE_CALLS = {
    "page": "/api/v2/jobs/page",
    "page-search-filter-sort": "/api/v2/jobs/page?q=release&status=completed&provider=p-realdebrid&sort=name&order=asc",
    "page-200-by-size": "/api/v2/jobs/page?per_page=200&sort=size",
    "page-last": "/api/v2/jobs/page?page=200",
    "dashboard-recent": "/api/v2/jobs/page?sort=updated_at&order=desc&per_page=25",
    "dashboard-day-counts": "/api/v2/jobs/day-counts?since=2026-03-01T00:00:00Z&until=2026-03-02T00:00:00Z",
}


def record(phase: str, **values) -> None:
    line = json.dumps({"phase": phase, "backend": BACKEND, **values})
    with open(os.environ["BENCH_RESULTS"], "a", encoding="utf-8") as handle:
        handle.write(line + "\n")
    print(line, flush=True)
