"""Fill the throwaway demo instance with fictional data (run by instance.sh only)."""
import json
import os
import random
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

BASE = os.environ["BASE_URL"]
EMAIL, PASSWORD = os.environ["ADMIN_EMAIL"], os.environ["ADMIN_PASSWORD"]
NAMES = ["debian-13.2.0-amd64-netinst.iso", "ubuntu-26.04-desktop-amd64.iso",
         "Big.Buck.Bunny.2008.2160p.WEB-DL.x265.HDR.10bit-DEMO", "Sintel.2010.1080p.BluRay.x264-OPEN",
         "Tears.of.Steel.2012.2160p", "Fedora-Workstation-43-x86_64", "archlinux-2026.12.01-x86_64.iso",
         "Cosmos.Laundromat.2015.Open.Movie.Project.Extended.Restored.Edition.Complete.Collection.2160p.HDR.MULTI",
         "Spring.2019.1080p", "LibriVox - Les Misérables (FLAC)"]
STATUSES = ["completed"] * 12 + ["failed"] * 3 + ["downloading"] * 3 + [
    "waiting_files_selection", "cancelled", "ready", "queued", "sending", "created"]

if "127.0.0.1" not in BASE or BASE.endswith(":5000"):
    raise SystemExit(f"refusing to seed {BASE}")
http = requests.Session()
http.trust_env = False
headers: dict[str, str] = {}


def call(method: str, url: str, body: dict | None = None):
    response = http.request(method, BASE + url, headers=headers, json=body, timeout=30)
    if response.status_code >= 300:
        print("!!", method, url, response.status_code, response.text[:200])
        return {}
    return response.json() if response.content else {}


def items(payload):
    return payload if isinstance(payload, list) else next(v for v in payload.values() if isinstance(v, list))


call("POST", "/api/v2/setup/first-admin", {"email": EMAIL, "password": PASSWORD, "display_name": "Camille Martin"})
headers["X-Api-Key"] = call("POST", "/api/v2/auth/login", {"email": EMAIL, "password": PASSWORD})["token"]
call("PATCH", "/api/v2/me", {"preferred_language": "fr"})
if os.environ.get("L2N_EMPTY"):
    print("seeded nothing: a new installation")
    raise SystemExit(0)
repos = build_repositories(Settings())
admin = repos.user_repository.get_by_email(EMAIL)
with repos.job_repository.db.connect() as conn:
    conn.execute("UPDATE users SET can_use_local_space = 1 WHERE id = ?", (admin.id,))
    conn.commit()

for kind, name, default in (("realdebrid", "Real-Debrid maison", True), ("alldebrid", "AllDebrid secours", False)):
    call("POST", "/api/v2/providers", {"provider_type": kind, "name": name, "api_key": "fictif", "is_default": default})
for name, default in (("NAS du salon", True), ("Archives longue durée", False)):
    call("POST", "/api/v2/destinations", {"destination_type": "local", "name": name, "is_default": default})
prowlarr = {"enabled": True, "base_url": f"http://127.0.0.1:{os.environ['PROWLARR_PORT']}", "api_key": "fictif"}
call("PATCH", "/api/v2/admin/prowlarr", {**prowlarr, "label": "Prowlarr maison"})
call("PATCH", "/api/v2/me/prowlarr", prowlarr)

now = utc_now_iso()
for name, mail, active in (("Alex Dupont", "alex@exemple.test", True), ("Sam Nguyen", "sam@exemple.test", True),
                           ("Compte désactivé", "ancien@exemple.test", False)):
    repos.user_repository.create(User(
        id=str(uuid.uuid4()), email=mail, display_name=name, role="user", is_active=active,
        created_at=now, updated_at=now, email_verified_at=now if active else None,
        email_verification_token=str(uuid.uuid4()), password_hash=generate_password_hash(PASSWORD)))
for title, level, kind in (("Maintenance du NAS samedi 8 h", "warning", "maintenance"),
                           ("Nouveau : recherche Prowlarr", "info", "news")):
    call("POST", "/api/v2/admin/announcements", {
        "title": title, "body": "Contenu fictif : le partage sera indisponible environ une heure.",
        "severity": level, "type": kind, "is_active": True, "enabled": True,
        "show_as_banner": True, "audience": "all"})
call("POST", "/api/v2/me/api-keys", {"name": "Script de sauvegarde", "scopes": ["jobs:read"]})
channel = call("POST", "/api/v2/notifications/configs", {
    "name": "Gotify maison", "channel": "gotify", "is_enabled": True,
    "config": {"server_url": "http://127.0.0.1:9", "token": "fictif"}})
if "id" in channel:
    call("POST", "/api/v2/notifications/rules", {
        "name": "Échecs de job", "config_id": channel["id"], "is_enabled": True, "severity_min": "error"})

# A long name and address, not verified and expired: what the user list must hold.
past = (datetime.now(UTC) - timedelta(days=20)).isoformat()
repos.user_repository.create(User(
    id=str(uuid.uuid4()), email="dominique.tres.long.prenom.compose@domaine-de-demonstration-tres-long.test",
    display_name="Dominique Lefèvre-Montgolfier de la Fontaine", role="user", is_active=True,
    created_at=now, updated_at=now, email_verification_token=str(uuid.uuid4()), account_expires_at=past,
    password_hash=generate_password_hash(PASSWORD)))
# Deliveries in every state, for the notification log.
for n, (status, severity, kind, title, message) in enumerate((
        ("sent", "info", "job.completed", "Job completed", "Job completed successfully."),
        ("failed", "error", "destination.failed", "Destination failed",
         "Destination connection error. Please check the URL and network access."),
        ("retrying", "warning", "provider.failed", "Provider failed", "Provider temporarily unavailable. Please retry later."),
        ("pending", "critical", "disk_low", "Espace disque faible", "Moins de 5 % d'espace libre."))):
    at = (datetime.now(UTC) - timedelta(minutes=37 * n + 3)).isoformat()
    repos.notification_event_repository.create(NotificationEvent(
        id=str(uuid.uuid4()), user_id=admin.id, job_id=None, type=kind, severity=severity, title=title,
        message=message, payload_json="{}", status=status, attempts=1, max_attempts=3,
        last_error="Connection refused" if status == "failed" else None, triggered_by_rule_ids_json="[]",
        triggered_by_config_ids_json=json.dumps([channel["id"]]) if channel.get("id") else "[]",
        next_retry_at=None, created_at=at, updated_at=at, sent_at=at if status == "sent" else None))

call("POST", "/api/v2/admin/oidc-providers/", {
    "name": "Annuaire maison", "slug": "annuaire", "enabled": False, "issuer": "https://sso.exemple.test", "client_id": "link2nas",
    "client_secret": "fictif", "scopes": "openid email profile", "button_label": "Annuaire", "auto_create_users": False,
    "allowed_domains": [], "state_ttl_seconds": 600, "exchange_code_ttl_seconds": 60, "sort_order": 0})

# A file in the local space, so that the clean-up window can be opened.
space = Path(Settings().USERDATA_DIR) / str(admin.id) / "local" / "Films"
space.mkdir(parents=True, exist_ok=True)
(space / "Big.Buck.Bunny.2008.mkv").write_bytes(b"\0" * 65536)

providers, destinations = items(call("GET", "/api/v2/providers")), items(call("GET", "/api/v2/destinations"))
rnd, rows = random.Random(7), []
for n in range(64):
    status = "downloading" if n >= 62 else "waiting_files_selection" if n == 61 else "failed" if n == 60 else rnd.choice(STATUSES)
    title = NAMES[n % len(NAMES)] + ("" if n < len(NAMES) else f".lot{n:02d}")
    files = [{"id": i + 1, "path": f"/{title}/partie-{i + 1:02d}.mkv", "bytes": rnd.randint(10**7, 3 * 10**9), "selected": 1}
             for i in range(rnd.choice([1, 1, 1, 8, 24]))]
    done, send = status in ("completed", "ready"), rnd.random() < 0.6
    links = [{"file_id": f["id"], "filename": f["path"].split("/")[-1], "filesize": f["bytes"],
              "relative_path": f["path"].lstrip("/"),
              "url": f"https://dl.example.invalid/d/{rnd.getrandbits(128):032x}"} for f in files] if done else []
    provider, destination = rnd.choice(providers), rnd.choice(destinations)
    payload = {"id": f"{rnd.getrandbits(52):013x}", "filename": title, "bytes": sum(f["bytes"] for f in files),
               "progress": 100 if done else rnd.randint(3, 92), "status": status, "files": files, "links": []}
    created = (datetime.now(UTC) - timedelta(minutes=(63 - n) * 97)).isoformat()
    row = {f.name: None for f in fields(Job)}
    row.update(
        id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"demo-job-{n}")), user_id=admin.id,
        source_type=rnd.choice(["magnet", "magnet", "torrent_file", "direct_link"]),
        source_value=f"magnet:?xt=urn:btih:{rnd.getrandbits(160):040x}&dn={title}", status=status,
        provider_config_id=provider["id"], provider_name=provider["provider_type"],
        provider_profile_name=provider["name"], provider_resource_id=payload["id"], provider_status=status,
        provider_payload_json=json.dumps(payload), destination_config_id=destination["id"] if send else None,
        destination_name="local" if send else None, destination_profile_name=destination["name"] if send else None,
        output_mode="per_file" if len(files) > 1 else "single", output_links_json=json.dumps(links) if links else None,
        created_at=created, updated_at=created, completed_at=created if done else None,
        send_to_destination=int(send), sent_to_destination=int(send and done),
        destination_progress=100 if send and done else 0,
        error_message="Provider error. Please retry or check the provider configuration." if status == "failed" else None)
    rows.append(row)
# Rows that cover what the random ones may not: a transfer under way, a failed
# one and a job not started yet, near the top; a very long name on the newest
# job, so that it is the first row everywhere.
nas = destinations[0]
to_nas = {"destination_config_id": nas["id"], "destination_name": "local",
          "destination_profile_name": nas["name"], "send_to_destination": 1}
cases = {
    59: {**to_nas, "status": "ready", "destination_status": "downloading", "destination_progress": 37,
         "sent_to_destination": 0},
    58: {**to_nas, "status": "completed", "destination_status": "failed", "sent_to_destination": 0,
         "destination_progress": 0, "destination_message": "Local write failed: no space left on device"},
    57: {"status": "created", "sent_to_destination": 0, "destination_status": None},
    63: {"filename": "Une.compilation.au.nom.vraiment.tres.long.pour.verifier.que.rien.ne.se.coupe."
         "2160p.WEB-DL.DDP5.1.Atmos.DV.HDR.H265.MULTI.VFF.VOSTFR-EQUIPE.au.nom.interminable"},
}
for index, change in cases.items():
    name = change.pop("filename", None)
    if name:
        payload = json.loads(rows[index]["provider_payload_json"])
        rows[index]["provider_payload_json"] = json.dumps({**payload, "filename": name})
        rows[index]["source_value"] = f"magnet:?xt=urn:btih:{'0' * 40}&dn={name}"
    if "status" in change:
        rows[index]["provider_status"] = change["status"]
    rows[index].update(change)
for row in rows:
    repos.job_repository.create(Job(**row))
print("seeded", len(rows), "jobs,", len(providers), "providers,", len(destinations), "destinations")
