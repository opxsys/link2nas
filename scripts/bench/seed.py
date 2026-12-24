"""Synthetic users, profiles and jobs: one user per size, deterministic data."""
import json
import os
import random
import uuid
from dataclasses import fields
from datetime import UTC, datetime, timedelta

from guard import BACKEND, STATE

from werkzeug.security import generate_password_hash

from app import create_app
from backend.models.job import Job
from backend.models.user import User
from backend.repositories.factory import build_repositories
from backend.utils.time import utc_now_iso
from config import Settings

PASSWORD = uuid.uuid4().hex
STATUSES = ["completed", "failed", "downloading", "waiting_files_selection", "cancelled", "ready"]
WEIGHTS = [70, 10, 5, 2, 8, 5]


def make_user(client, repos, size):
    now = utc_now_iso()
    user = User(id=str(uuid.uuid4()), email=f"bench{size}@example.invalid", display_name="Bench",
                role="super_admin", is_active=True, created_at=now, updated_at=now,
                email_verified_at=now, email_verification_token=str(uuid.uuid4()),
                password_hash=generate_password_hash(PASSWORD), can_use_local_space=True)
    repos.user_repository.create(user)
    login = client.post("/api/v2/auth/login", json={"email": user.email, "password": PASSWORD})
    headers = {"X-Api-Key": login.get_json()["token"]}

    def created(url, body):
        response = client.post(url, headers=headers, json=body)
        assert response.status_code < 300, response.get_json()
        return response.get_json()

    providers = [created("/api/v2/providers", {"provider_type": kind, "name": f"p-{kind}", "api_key": "dummy",
                                               "is_default": kind == "realdebrid"})
                 for kind in ("realdebrid", "alldebrid")]
    destinations = [created("/api/v2/destinations", {"destination_type": "local", "name": f"local{i}",
                                                     "is_default": i == 0}) for i in range(2)]
    return user, headers["X-Api-Key"], providers, destinations


def make_job(rnd, n, user, provider, destination):
    draw = rnd.random()
    count = 1 if draw < 0.80 else (8 if draw < 0.95 else 50)
    status = rnd.choices(STATUSES, WEIGHTS)[0]
    title = f"Example.Release.{n:05d}.1080p.WEB.x264-GRP"
    files = [{"id": i + 1, "path": f"/{title}/file.part{i + 1:02d}.mkv",
              "bytes": rnd.randint(10**6, 4 * 10**9), "selected": 1} for i in range(count)]
    done = status in ("completed", "ready")
    links = [{"file_id": f["id"], "filename": f["path"].split("/")[-1], "filesize": f["bytes"],
              "relative_path": f["path"].lstrip("/"),
              "url": f"https://dl.example.invalid/d/{rnd.getrandbits(128):032x}/{f['path'].split('/')[-1]}",
              "debrid_link": f"https://host.example.invalid/d/{rnd.getrandbits(128):032x}",
              "provider_download_id": f"{rnd.getrandbits(52):013x}"} for f in files] if done else []
    payload = {"id": f"{rnd.getrandbits(52):013x}", "filename": title, "bytes": sum(f["bytes"] for f in files),
               "progress": 100 if done else rnd.randint(0, 99), "status": status, "files": files,
               "links": [f"https://host.example.invalid/l/{rnd.getrandbits(128):032x}" for _ in files] if done else []}
    created = (datetime(2026, 1, 1, tzinfo=UTC) + timedelta(minutes=n * 30)).isoformat()
    flag = False if BACKEND == "postgres" else 0
    values = {f.name: None for f in fields(Job)}
    values.update(
        id=str(uuid.uuid4()), user_id=user.id, source_type="magnet",
        source_value=f"magnet:?xt=urn:btih:{rnd.getrandbits(160):040x}&dn={title}"
                     "&tr=udp%3A%2F%2Ftracker.example.invalid%3A1337%2Fannounce",
        status=status, provider_config_id=provider["id"], provider_name=provider["provider_type"],
        provider_profile_name=provider["name"], provider_resource_id=payload["id"], provider_status=status,
        provider_payload_json=json.dumps(payload), destination_config_id=destination["id"],
        destination_name="local", destination_profile_name=destination["name"],
        output_mode="per_file" if count > 1 else "single",
        output_links_json=json.dumps(links) if links else None,
        created_at=created, updated_at=created, send_to_destination=flag, sent_to_destination=flag,
        destination_progress=0)
    return values


def main():
    client = create_app().test_client()
    repos = build_repositories(Settings())
    with repos.job_repository.db.connect() as conn:
        row = conn.execute("SELECT COUNT(*) AS n FROM users").fetchone()
        assert row["n"] == 0, "the benchmark database must be empty"
    placeholder = "%s" if BACKEND == "postgres" else "?"
    state = {}
    for size in map(int, os.environ["BENCH_SIZES"].split()):
        rnd = random.Random(size)
        user, token, providers, destinations = make_user(client, repos, size)
        rows = [make_job(rnd, n, user, rnd.choice(providers), rnd.choice(destinations)) for n in range(size)]
        columns = list(rows[0])
        sql = f"INSERT INTO jobs ({','.join(columns)}) VALUES ({','.join([placeholder] * len(columns))})"
        with repos.job_repository.db.connect() as conn:
            conn.cursor().executemany(sql, [[row[c] for c in columns] for row in rows])
            conn.commit()
        state[size] = {"token": token, "user": user.id, "job": rows[-1]["id"]}
    with repos.job_repository.db.connect() as conn:
        conn.cursor().execute("ANALYZE")
        conn.commit()
    with open(STATE, "w", encoding="utf-8") as handle:
        json.dump(state, handle)


main()
