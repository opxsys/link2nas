"""Internal calls (no network, no gunicorn): SQL queries, connections, time, size."""
import gzip
import json
import os
import platform
import time

from guard import BACKEND, PAGE_CALLS, STATE, record

totals = {"queries": 0, "connections": 0, "db": 0.0}


def timed(function, *args, **kwargs):
    start = time.perf_counter()
    try:
        return function(*args, **kwargs)
    finally:
        totals["db"] += time.perf_counter() - start


def instrument():
    if BACKEND == "postgres":
        import psycopg

        execute, connect = psycopg.Cursor.execute, psycopg.connect

        def counted_execute(self, *args, **kwargs):
            totals["queries"] += 1
            return timed(execute, self, *args, **kwargs)

        def counted_connect(*args, **kwargs):
            totals["connections"] += 1
            return timed(connect, *args, **kwargs)

        psycopg.Cursor.execute, psycopg.connect = counted_execute, counted_connect
        return

    import sqlite3

    real = sqlite3.connect

    class Connection(sqlite3.Connection):
        def execute(self, sql, *args):
            if not sql.lstrip().upper().startswith("PRAGMA"):
                totals["queries"] += 1
            return timed(super().execute, sql, *args)

    def counted_connect(*args, **kwargs):
        totals["connections"] += 1
        return timed(real, *args, factory=Connection, **kwargs)

    sqlite3.connect = counted_connect


instrument()
from app import create_app  # noqa: E402  (after instrumentation)

client = create_app().test_client()
with open(STATE, encoding="utf-8") as handle:
    state = json.load(handle)

record("meta", revision=os.environ["BENCH_REVISION"], python=platform.python_version(),
       cpus=os.cpu_count(), date=time.strftime("%Y-%m-%d"))

for size, user in state.items():
    headers = {"X-Api-Key": user["token"]}
    for name, url in (("list", "/api/v2/jobs"), ("status", "/api/v2/jobs?status=failed"),
                      ("detail", "/api/v2/jobs/" + user["job"]),
                      ("control-center", "/api/v2/system/control-center"), *PAGE_CALLS.items()):
        totals.update(queries=0, connections=0, db=0.0)
        start = time.perf_counter()
        response = client.get(url, headers=headers)
        elapsed = time.perf_counter() - start
        if response.status_code == 404 and name in PAGE_CALLS:
            continue
        assert response.status_code == 200, (url, response.status_code)
        extra = {}
        if name == "list":
            extra["gzip_bytes"] = len(gzip.compress(response.data, 6))
            with open(os.path.join(os.environ["BENCH_WORK"], f"list{size}.json"), "wb") as handle:
                handle.write(response.data)
        record("internal", size=int(size), call=name, queries=totals["queries"],
               connections=totals["connections"], db_ms=round(totals["db"] * 1000),
               total_ms=round(elapsed * 1000), bytes=len(response.data), **extra)
