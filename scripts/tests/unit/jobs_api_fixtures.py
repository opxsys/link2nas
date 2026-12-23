"""Deterministic jobs covering every serialization branch, and an SQL statement counter.

Built on the permission fixtures: SQLite by default, TEST_POSTGRES_DSN for PostgreSQL.
"""

import json
import os
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from unittest.mock import patch

from destination_permission_fixtures import PermissionTestCase

from backend.models.api_token import ApiToken
from backend.models.destination_config import DestinationConfig
from backend.models.job import Job
from backend.models.provider_config import ProviderConfig
from backend.models.user import User
from backend.services_v2.provider_factory import UserProviderFactory

STAMP = "2026-01-01T00:00:00+00:00"


class JobsApiTestCase(PermissionTestCase):
    def setUp(self):
        super().setUp()
        self.app.config["USER_PROVIDER_FACTORY_V2"] = UserProviderFactory(
            settings=None, provider_config_repository=self.repos.provider_config_repository)

    def make_account(self):
        """A user with fixed profiles. Ids share a nonce that normalize() removes."""
        nonce = uuid.uuid4().hex
        user = User(id=f"{nonce}-user", email=f"{nonce}@example.invalid", display_name="golden",
                    role="user", is_active=True, created_at=STAMP, updated_at=STAMP,
                    email_verification_token=str(uuid.uuid4()), can_use_local_space=True)
        self.users.create(user)
        self.repos.api_token_repository.create(ApiToken(
            id=f"{nonce}-token-id", user_id=user.id, token=f"{nonce}-token", label="t",
            # A session opened now: an old one would have expired.
            is_active=True, created_at=datetime.now(UTC).isoformat(), updated_at=STAMP))
        for key, kind, enabled, default in (("rd", "realdebrid", True, True), ("ad", "alldebrid", True, False),
                                            ("off", "realdebrid", False, False)):
            self.repos.provider_config_repository.upsert(ProviderConfig(
                id=f"{nonce}-p-{key}", user_id=user.id, provider_type=kind, name=f"provider {key}",
                is_enabled=enabled, is_default=default, encrypted_api_key=None, account_expires_at=None,
                created_at=STAMP, updated_at=STAMP))
        for key, kind, enabled, default in (("local", "local", True, True), ("nas", "synology", True, False),
                                            ("off", "local", False, False)):
            self.repos.destination_config_repository.upsert(DestinationConfig(
                id=f"{nonce}-d-{key}", user_id=user.id, destination_type=kind, name=f"destination {key}",
                is_enabled=enabled, is_default=default, config_json="{}", created_at=STAMP, updated_at=STAMP))
        return nonce, user, {"X-Api-Key": f"{nonce}-token"}

    def add_job(self, nonce, number, **values):
        defaults = dict(
            id=f"{nonce}-job-{number:03d}", user_id=f"{nonce}-user", source_type="magnet",
            source_value=f"magnet:?xt=urn:btih:{number:040d}&dn=Example+{number}", status="completed",
            provider_config_id=f"{nonce}-p-rd", provider_name="realdebrid", provider_profile_name="provider rd",
            provider_resource_id=f"r{number}", provider_status="downloaded", provider_payload_json=None,
            destination_config_id=None, destination_name=None, destination_profile_name=None,
            output_mode="single", output_links_json=None, unrestricted_at=None, error_message=None,
            created_at=f"2026-01-{number % 28 + 1:02d}T00:00:{number % 60:02d}+00:00", updated_at=STAMP,
            started_at=None, completed_at=None)
        job = Job(**{**defaults, **values})
        self.jobs.create(job)
        return job.id

    def seed_catalogue(self, nonce):
        user_id = f"{nonce}-user"
        local_file = os.path.join(self.settings.USERDATA_DIR, user_id, "local", "dir", "a.mkv")
        link = {"file_id": 1, "filename": "a.mkv", "filesize": 11, "relative_path": "dir/a.mkv",
                "url": "https://example.invalid/a", "debrid_link": "https://example.invalid/da",
                "provider_download_id": "dl1"}
        files = [{"id": 1, "path": "/dir/a.mkv", "bytes": 11}, {"id": 2, "path": "/dir/b.mkv", "filesize": 22},
                 "not-a-dict"]
        local = dict(destination_config_id=f"{nonce}-d-local", destination_name="local",
                     destination_profile_name="destination local")
        nas = dict(destination_config_id=f"{nonce}-d-nas", destination_name="synology",
                   destination_profile_name="destination nas")
        cases = [
            dict(provider_payload_json=json.dumps({"filename": "A", "bytes": 11, "files": files[:1],
                                                   "links": ["https://example.invalid/p"]}),
                 output_links_json=json.dumps([link]), destination_path=local_file, **local),
            dict(provider_payload_json=json.dumps({"name": "B", "size": 33, "progress": 42, "files": files}),
                 output_links_json=json.dumps([link, {"filename": "b.mkv", "url": "https://example.invalid/b"}]),
                 output_mode="per_file", destination_path="/volume1/b", send_to_destination=True,
                 sent_to_destination=True, destination_status="completed", destination_message="sent",
                 destination_message_key="k", destination_message_params=json.dumps({"n": 1}),
                 destination_progress=100, **nas),
            dict(status="ready", output_links_json=json.dumps([link, "junk"])),
            dict(status="downloading", provider_payload_json="{broken", output_links_json="{broken"),
            dict(status="failed", provider_config_id=f"{nonce}-p-off", error_message="boom"),
            dict(status="failed", provider_config_id=None, provider_name="torbox", provider_profile_name=None),
            dict(source_type="direct_link", source_value="https://example.invalid/file",
                 provider_payload_json=json.dumps({"files": "not-a-list"})),
            dict(destination_config_id=f"{nonce}-d-off", destination_name="local",
                 destination_path="/elsewhere/c"),
            dict(destination_config_id="gone", destination_name="unknown-kind"),
            dict(source_type="torrent_file", source_value="torrent:abc", status="waiting_files_selection",
                 provider_payload_json=json.dumps(["not", "a", "dict"])),
            dict(status="created", provider_config_id=None, provider_name=None, provider_profile_name=None,
                 provider_resource_id=None, provider_status=None),
        ]
        return [self.add_job(nonce, number, **case) for number, case in enumerate(cases, start=1)]

    def normalize(self, nonce, payload):
        """Canonical text of a response, without what changes between runs.

        Text comparison keeps 1 and true distinct, which == would not.
        """
        text = json.dumps(payload, sort_keys=True, indent=1)
        return text.replace(self.settings.USERDATA_DIR, "<USERDATA>").replace(nonce, "N")

    @contextmanager
    def count_statements(self):
        """SQL statements sent to the database inside the block."""
        statements = []
        if os.environ.get("TEST_POSTGRES_DSN"):
            import psycopg

            original = psycopg.Cursor.execute

            def execute(cursor, query, *args, **kwargs):
                statements.append(str(query))
                return original(cursor, query, *args, **kwargs)

            with patch.object(psycopg.Cursor, "execute", execute):
                yield statements
            return

        database = type(self.jobs.db)
        connect = database.connect

        def trace(sql):
            if sql.split(None, 1)[0].upper() in {"SELECT", "INSERT", "UPDATE", "DELETE"}:
                statements.append(sql)

        def traced(db):
            conn = connect(db)
            conn.set_trace_callback(trace)
            return conn

        with patch.object(database, "connect", traced):
            yield statements
