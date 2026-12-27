"""Steps of run_upgrade_test.sh, run from inside a copy of one version of the code."""
import hashlib
import json
import os
import subprocess
import sys
import time

from guard import BACKEND, STATE

from config import Settings

# Sizes whose responses are compared; the largest only weighs on the migration.
COMPARED = ("100", "1000")
TABLES = ("users", "api_tokens", "provider_configs", "destination_configs", "jobs")


def database():
    from backend.storage.db import Database
    from backend.storage.postgres_db import PostgresDatabase

    settings = Settings()
    if BACKEND == "postgres":
        return PostgresDatabase(settings.V2_POSTGRES_DSN)
    return Database(str(settings.V2_SQLITE_PATH))


def rows(sql):
    with database().connect() as conn:
        return [dict(row) for row in conn.execute(sql).fetchall()]


def prepare():
    """Statuses as untidy as the filter and the counters accept, and no SQLite
    statistics: the application never runs ANALYZE."""
    with database().connect() as conn:
        for number, status in enumerate(("Completed", " FAILED ", "\tready")):
            conn.execute(f"UPDATE jobs SET status = '{status}' WHERE id IN "
                         f"(SELECT id FROM jobs ORDER BY created_at, id LIMIT 3 OFFSET {number * 3})")
        if BACKEND == "sqlite":
            conn.execute("DROP TABLE IF EXISTS sqlite_stat1")
        conn.commit()


def capture_job_queries():
    """Records the SELECTs on jobs sent by the application."""
    seen = []
    if BACKEND == "postgres":
        import psycopg

        execute = psycopg.Cursor.execute

        def recording(self, query, params=None, **kwargs):
            if "FROM jobs" in str(query):
                seen.append((str(query), params))
            return execute(self, query, params, **kwargs)

        psycopg.Cursor.execute = recording
    else:
        import sqlite3

        connect = sqlite3.connect

        def recording(*args, **kwargs):
            conn = connect(*args, **kwargs)
            # The traced text has its parameters filled in.
            conn.set_trace_callback(lambda sql: seen.append((sql, None)) if "FROM jobs" in sql else None)
            return conn

        sqlite3.connect = recording
    return seen


def explain(sql, params):
    prefix = "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) " if BACKEND == "postgres" else "EXPLAIN QUERY PLAN "
    with database().connect() as conn:
        result = conn.execute(prefix + sql, params or ()).fetchall()
    return [dict(row)["QUERY PLAN" if BACKEND == "postgres" else "detail"] for row in result]


def table_hash(table, columns):
    """Hash of the given columns, or of all of them; returns (columns, hash)."""
    data = rows(f"SELECT * FROM {table} ORDER BY id")
    columns = columns or sorted(data[0]) if data else columns or []
    text = json.dumps([[row[c] for c in columns] for row in data], default=str)
    return columns, hashlib.sha256(text.encode()).hexdigest()


def stale_rows():
    """(jobs not filled yet, jobs)."""
    row = rows("SELECT COUNT(*) AS total, SUM(CASE WHEN derived_version IS NULL THEN 1 ELSE 0 END) AS stale "
               "FROM jobs")[0]
    return int(row["stale"] or 0), int(row["total"])


def interrupt():
    """Kills a first start of the new code while it fills the columns."""
    try:
        stale, total = stale_rows()
    except Exception:  # an older release: the columns do not exist yet
        stale = total = 0
    if total and not stale:
        # The old release (beta.10 or later) filled them itself: nothing to cut short.
        print(f"[INFO] nothing to migrate: the old release already filled all {total} rows")
        return
    code = ("from config import Settings; from backend.repositories.factory import build_repositories; "
            "build_repositories(Settings())")
    process = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        while process.poll() is None:
            try:
                stale, total = stale_rows()
            except Exception:  # the column does not exist yet
                stale = total = 0
            if 0 < stale < total:
                process.kill()
                break
            time.sleep(0.002)
    finally:
        process.wait()
    stale, total = stale_rows()
    if not 0 < stale < total:
        sys.exit(f"[KO] not interrupted half way: {stale} of {total} rows left")
    print(f"[INFO] killed during the fill: {stale} of {total} rows left to fill")


def check_filled():
    """Every row carries what its sources give."""
    from backend.services_v2.job_support.list_fields import derive_list_fields

    wrong = []
    for row in rows("SELECT * FROM jobs"):
        expected = derive_list_fields(
            job_id=row["id"], source_type=row["source_type"], source_value=row["source_value"],
            provider_payload_json=row["provider_payload_json"], output_links_json=row["output_links_json"])
        if row["derived_version"] is None or tuple(row[c] for c in expected._fields) != tuple(expected):
            wrong.append(row["id"])
    if wrong:
        sys.exit(f"[KO] {len(wrong)} rows not filled or wrong")
    print(f"[INFO] list columns correct on all {stale_rows()[1]} jobs")


def old_writes():
    """The previous release, back on the migrated database, creates and updates jobs."""
    from backend.repositories.factory import build_repositories

    jobs = build_repositories(Settings()).job_repository
    with open(STATE, encoding="utf-8") as handle:
        user = json.load(handle)[COMPARED[0]]["user"]
    first, second, third = jobs.list_for_user(user)[:3]
    first.provider_payload_json = json.dumps({"filename": "refreshed by the old release", "bytes": 5})
    first.updated_at = "2030-01-01T00:00:00+00:00"
    jobs.update_refresh_state(first)
    second.output_links_json = json.dumps([{"filename": "unrestricted by the old release", "filesize": 6}])
    jobs.update_unrestrict_state(second)
    third.id = "created-by-the-old-release"
    jobs.create(third)
    print("[INFO] old release: 2 jobs updated and 1 created;", "%d rows stale" % stale_rows()[0])


def check_old_writes():
    check_filled()
    names = [row["display_name"] for row in rows("SELECT display_name FROM jobs")]
    if "refreshed by the old release" not in names:
        sys.exit("[KO] the old release's update is not in the list columns")


def snapshot(path, reference=None):
    seen = capture_job_queries()
    from app import create_app

    client = create_app().test_client()
    with open(STATE, encoding="utf-8") as handle:
        state = json.load(handle)
    responses, plans, timings = {}, {}, {}
    for size in COMPARED:
        headers = {"X-Api-Key": state[size]["token"]}
        calls = [("list", "/api/v2/jobs"), ("detail", "/api/v2/jobs/" + state[size]["job"]),
                 ("control-center", "/api/v2/system/control-center")]
        calls += [(f"status={s}", f"/api/v2/jobs?status={s}") for s in ("failed", "completed", "ready", "none")]
        for name, url in calls:
            seen.clear()
            response = client.get(url, headers=headers)
            assert response.status_code == 200, (url, response.status_code)
            body = response.get_json()
            if name == "control-center":
                del body["generated_at"], body["queue"]
            responses[f"{size} {name}"] = body
            if size == COMPARED[-1] and name in ("list", "status=failed", "control-center"):
                for sql, params in list(dict((q, (q, p)) for q, p in seen).values()):
                    start = time.perf_counter()
                    with database().connect() as conn:
                        conn.execute(sql, params or ()).fetchall()
                    plans.setdefault(name, []).append(
                        {"sql": " ".join(sql.split())[:160], "plan": explain(sql, params),
                         "ms": round((time.perf_counter() - start) * 1000, 1)})
    previous = json.load(open(reference, encoding="utf-8"))["columns"] if reference else {}
    columns, hashes = {}, {}
    for table in TABLES:
        columns[table], hashes[table] = table_hash(table, previous.get(table))
    index_sql = ("SELECT indexname AS name FROM pg_indexes WHERE tablename = 'jobs'" if BACKEND == "postgres"
                 else "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'jobs'")
    indexes = sorted(row["name"] for row in rows(index_sql))
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"responses": responses, "columns": columns, "hashes": hashes, "indexes": indexes, "plans": plans}, handle)


def compare(before_path, after_path, again_path):
    before, after, again = (json.load(open(p, encoding="utf-8")) for p in (before_path, after_path, again_path))
    failures = [f"response changed: {k}" for k in before["responses"]
                if before["responses"][k] != after["responses"][k]]
    failures += [f"rows changed: {t}" for t in TABLES if before["hashes"][t] != after["hashes"][t]]
    failures += [f"index dropped: {i}" for i in before["indexes"] if i not in after["indexes"]]
    failures += [f"a second start changed {k}" for k in ("hashes", "indexes") if after[k] != again[k]]
    for label, data in (("before", before), ("after", after)):
        for name, queries in data["plans"].items():
            for query in queries:
                print(f"PLAN {label} {name} ({query['ms']} ms): {query['sql']}")
                for line in query["plan"]:
                    if not line.lstrip().startswith(("Buffers", "Planning")):
                        print(f"    {line}")
    print("[INFO] indexes added:", sorted(set(after["indexes"]) - set(before["indexes"])))
    print(f"[INFO] {len(before['responses'])} responses and {len(TABLES)} tables compared")
    if failures:
        sys.exit("\n".join("[KO] " + f for f in failures))
    print("[OK] upgrade")


if __name__ == "__main__":
    step, arguments = sys.argv[1], sys.argv[2:]
    {"prepare": prepare, "snapshot": snapshot, "compare": compare, "interrupt": interrupt,
     "check-filled": check_filled, "old-writes": old_writes, "check-old-writes": check_old_writes}[step](*arguments)
