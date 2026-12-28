"""Fictional data for the user guide captures, in the language of the manual.

Run by instance.sh only, on a throwaway instance. Everything here is invented.
"""
import json
import os
import uuid
from dataclasses import fields
from datetime import UTC, datetime, timedelta
from pathlib import Path

import requests
from werkzeug.security import generate_password_hash

from backend.models.job import Job
from backend.models.notification_event import NotificationEvent
from backend.models.user import User
from backend.repositories.factory import build_repositories
from backend.utils.time import utc_now_iso
from config import Settings
from seed_texts import JOBS, TEXTS

BASE = os.environ["BASE_URL"]
LANG = os.environ.get("GUIDE_LANG", "fr")
SINGLE = bool(os.environ.get("GUIDE_SINGLE_USER"))
T = TEXTS[LANG]
ADMIN_EMAIL, ADMIN_PASSWORD = T["admin_email"], "guide-demo-password-2026"

if "127.0.0.1" not in BASE or BASE.endswith(":5000"):
    raise SystemExit(f"refusing to seed {BASE}")
http = requests.Session()
http.trust_env = False
headers: dict[str, str] = {}


def call(method: str, url: str, body: dict | None = None):
    response = http.request(method, BASE + url, headers=headers, json=body, timeout=30)
    if response.status_code >= 300:
        raise SystemExit(f"{method} {url}: {response.status_code} {response.text[:200]}")
    return response.json() if response.content else {}


def items(payload):
    return payload if isinstance(payload, list) else next(v for v in payload.values() if isinstance(v, list))


def ago(**delta) -> str:
    return (datetime.now(UTC) - timedelta(**delta)).isoformat()


if not SINGLE:
    call("POST", "/api/v2/setup/first-admin",
         {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD, "display_name": T["admin_name"]})
    headers["X-Api-Key"] = call("POST", "/api/v2/auth/login",
                                {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})["token"]
call("PATCH", "/api/v2/me", {"preferred_language": LANG})
me = call("GET", "/api/v2/me")
admin_id = me.get("id") or me["user"]["id"]

repos = build_repositories(Settings())
if not SINGLE:
    # The first administrator does not have the local space permission (see chapter 2).
    with repos.job_repository.db.connect() as conn:
        conn.execute("UPDATE users SET can_use_local_space = 1 WHERE id = ?", (admin_id,))
        conn.commit()
    now = utc_now_iso()
    for name, email, active, verified, local, expires in T["users"]:
        repos.user_repository.create(User(
            id=str(uuid.uuid4()), email=email, display_name=name, role="user", is_active=active,
            created_at=now, updated_at=now, email_verified_at=now if verified else None,
            email_verification_token=str(uuid.uuid4()), password_hash=generate_password_hash(ADMIN_PASSWORD),
            can_use_local_space=local, account_expires_at=ago(days=-expires) if expires else None))

for kind, name, default, days in (("realdebrid", T["provider_main"], True, 214),
                                  ("alldebrid", T["provider_backup"], False, 61)):
    call("POST", "/api/v2/providers", {"provider_type": kind, "name": name, "api_key": "fictif-guide",
                                       "is_default": default, "account_expires_at": ago(days=-days)})
call("POST", "/api/v2/destinations", {"destination_type": "synology", "name": T["nas"], "is_default": SINGLE,
                                      "config_json": json.dumps({"synology_url": "https://nas.example.test:5001",
                                                                 "username": "link2nas", "password": "fictif"})})
if not SINGLE:
    call("POST", "/api/v2/destinations", {"destination_type": "local", "name": T["local"], "is_default": True,
                                          "config_json": json.dumps({"base_path": "downloads"})})

prowlarr = {"enabled": True, "base_url": f"http://127.0.0.1:{os.environ['PROWLARR_PORT']}", "api_key": "fictif"}
call("PATCH", "/api/v2/admin/prowlarr", {**prowlarr, "label": "Prowlarr"})
call("PATCH", "/api/v2/me/prowlarr", prowlarr)

for title, body, severity, kind, acknowledge in T["announcements"]:
    call("POST", "/api/v2/admin/announcements", {
        "title": title, "body": body, "severity": severity, "type": kind, "is_active": True,
        "enabled": True, "show_as_banner": acknowledge, "require_acknowledgement": acknowledge,
        "audience": "all"})

for name, scopes in T["api_keys"]:
    call("POST", "/api/v2/me/api-keys", {"name": name, "scopes": scopes})

gotify = call("POST", "/api/v2/notifications/configs", {
    "name": T["gotify"], "channel": "gotify", "is_enabled": True,
    "config": {"server_url": "https://gotify.example.test", "token": "fictif"}})
webhook = call("POST", "/api/v2/notifications/configs", {
    "name": T["webhook"], "channel": "webhook", "is_enabled": True,
    "config": {"url": "https://hooks.example.test/link2nas", "method": "POST"}})
for name, channel, severity, types in ((T["rule_errors"], gotify, "error", []),
                                       (T["rule_done"], webhook, "info", ["job.completed"])):
    call("POST", "/api/v2/notifications/rules", {
        "name": name, "config_id": channel["id"], "severity_min": severity,
        "event_types": types, "is_enabled": True})

for n, (status, severity, kind, title, message) in enumerate((
        ("sent", "info", "job.completed", "Job completed", "Job completed successfully."),
        ("failed", "error", "destination.failed", "Destination failed",
         "Destination connection error. Please check the URL and network access."),
        ("sent", "warning", "provider.failed", "Provider failed",
         "Provider temporarily unavailable. Please retry later."))):
    at = ago(minutes=41 * n + 6)
    repos.notification_event_repository.create(NotificationEvent(
        id=str(uuid.uuid4()), user_id=admin_id, job_id=None, type=kind, severity=severity, title=title,
        message=message, payload_json="{}", status=status, attempts=1, max_attempts=3,
        last_error="Connection refused" if status == "failed" else None, triggered_by_rule_ids_json="[]",
        triggered_by_config_ids_json=json.dumps([gotify["id"]]), next_retry_at=None, created_at=at,
        updated_at=at, sent_at=at if status == "sent" else None))

call("PUT", "/api/v2/admin/smtp-settings", {
    "enabled": True, "host": "smtp.example.test", "port": 587, "use_tls": True, "use_ssl": False,
    "username": "link2nas", "password": "fictif", "from_email": "link2nas@example.test", "from_name": "Link2NAS"})
call("POST", "/api/v2/admin/oidc-providers/", {
    "name": T["oidc"], "slug": "sso", "enabled": True, "issuer": "https://sso.example.test",
    "client_id": "link2nas", "client_secret": "fictif", "scopes": "openid email profile",
    "button_label": T["oidc_button"], "auto_create_users": False, "allowed_domains": [],
    "state_ttl_seconds": 600, "exchange_code_ttl_seconds": 60, "sort_order": 0})

# A file in the local space, for the "My space" section.
if not SINGLE:
    folder = Path(Settings().USERDATA_DIR) / str(admin_id) / "local" / "downloads" / T["folder"]
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "Big.Buck.Bunny.2008.1080p.mkv").write_bytes(b"\0" * 262144)

providers = {p["name"]: p for p in items(call("GET", "/api/v2/providers"))}
destinations = {d["name"]: d for d in items(call("GET", "/api/v2/destinations"))}
main = providers[T["provider_main"]]
for n, case in enumerate(JOBS):
    title, status, source, size_gb, extra = case["name"], case["status"], case["source"], case["gb"], case.get("extra", {})
    count = case.get("files", 1)
    parts = [f"{title}/part-{i:02d}.mkv" for i in range(1, count + 1)] if count > 1 else [title]
    size = int(size_gb * 10**9 // count)
    files = [{"id": i, "path": f"/{path}", "bytes": size, "selected": 1} for i, path in enumerate(parts, 1)]
    done = status in ("completed", "ready")
    links = [{"file_id": f["id"], "filename": f["path"].split("/")[-1], "filesize": f["bytes"],
              "relative_path": f["path"].lstrip("/"),
              "url": f"https://download.example.test/d/{uuid.uuid5(uuid.NAMESPACE_URL, f['path']).hex}"}
             for f in files] if done else []
    payload = {"id": f"demo{n:02d}", "filename": title, "bytes": size * count, "status": status,
               "progress": case.get("progress", 100 if done else 0), "files": files, "links": []}
    target = {"nas": T["nas"], "local": T["local"]}.get(case.get("to", ""))
    if SINGLE and target == T["local"]:
        target = T["nas"]
    destination = destinations.get(target) if target else None
    provider = providers[T["provider_backup"]] if case.get("backup") else main
    created = ago(minutes=11 + n * 173)
    row = {f.name: None for f in fields(Job)}
    row.update(
        id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"guide-job-{n}")), user_id=admin_id, source_type=source,
        source_value=(f"https://files.example.test/{title}" if source == "direct_link"
                      else f"magnet:?xt=urn:btih:{uuid.uuid5(uuid.NAMESPACE_URL, title).hex}00000000&dn={title}"),
        status=status, provider_config_id=provider["id"], provider_name=provider["provider_type"],
        provider_profile_name=provider["name"], provider_resource_id=None if status == "created" else payload["id"],
        provider_status=None if status == "created" else status,
        provider_payload_json=None if status == "created" else json.dumps(payload),
        destination_config_id=destination["id"] if destination else None,
        destination_name=destination["destination_type"] if destination else None,
        destination_profile_name=destination["name"] if destination else None,
        output_mode="per_file" if count > 1 else "single", output_links_json=json.dumps(links) if links else None,
        created_at=created, updated_at=created, completed_at=created if done else None,
        send_to_destination=int(bool(destination)), sent_to_destination=0, destination_progress=0)
    if status == "failed":
        row["error_message"] = "Provider error. Please retry or check the provider configuration."
    row.update(extra)
    repos.job_repository.create(Job(**row))

print("seeded", len(JOBS), "jobs in", LANG)
