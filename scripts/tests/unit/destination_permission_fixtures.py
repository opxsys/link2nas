"""Shared fixture: real repositories and blueprints, fake provider and queue.

SQLite by default. Set TEST_POSTGRES_DSN to run the same tests on PostgreSQL:
each test gets its own schema, dropped afterwards. The scheduler reads every
user's jobs, so tests must not see each other's rows.
"""

import io
import json
import os
import sys
import tempfile
import types
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import patch

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from flask import Flask

# The worker and scheduler import create_app from the entry point, which would
# boot a real instance. They get a stub that returns the test app instead.
sys.modules.setdefault("app", types.SimpleNamespace(create_app=lambda: None))

from backend.models.api_token import ApiToken
from backend.models.destination_config import DestinationConfig
from backend.models.provider_config import ProviderConfig
from backend.models.user import User
from backend.repositories.factory import build_repositories
from backend.routes_v2.destinations import destinations_v2_bp
from backend.routes_v2.jobs import jobs_v2_bp
from backend.routes_v2.prowlarr_search import prowlarr_search_bp
from backend.routes_v2.qbittorrent_compat import qbittorrent_compat_v2_bp
from backend.routes_v2.settings import settings_v2_bp
from backend.services_v2 import local_download_worker, scheduler_loop
from backend.services_v2.destination_config_service import DestinationConfigService
from backend.services_v2.destination_factory import UserDestinationFactory
from backend.services_v2.destinations.local_destination import LocalDestination
from backend.services_v2.destinations.synology_destination import SynologyDestination
from backend.services_v2.job_service import JobService
from backend.services_v2.prowlarr_result_cache import ProwlarrResultCache
from backend.services_v2.provider_factory import UserProviderFactory
from backend.services_v2.user_api_key_service import UserApiKeyService
from backend.services_v2.user_context import UserContext
from backend.utils.time import utc_now_iso as now

LINKS = [{"url": "https://example.invalid/f", "filename": "f.bin", "filesize": 10}]


class FakeProvider:
    def add_magnet(self, value):
        return {"id": "r1"}

    def add_torrent_file(self, path):
        return {"id": "r1"}

    def delete_torrent(self, resource_id):
        return None

    def get_torrent_info(self, resource_id):
        return {"status": "downloaded", "links": []}


def magnet():
    return "magnet:?xt=urn:btih:" + uuid.uuid4().hex + "00000000"


class PermissionTestCase(unittest.TestCase):
    single_user = False

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)

        dsn = self._private_schema(os.environ.get("TEST_POSTGRES_DSN", ""))
        storage = os.path.join(_PROJECT_ROOT, "backend", "storage")
        self.settings = SimpleNamespace(
            V2_DATABASE_BACKEND="postgres" if dsn else "sqlite",
            V2_POSTGRES_DSN=dsn,
            V2_POSTGRES_SCHEMA_PATH=os.path.join(storage, "schema_postgres.sql"),
            V2_SQLITE_PATH=os.path.join(tmp.name, "db.sqlite3"),
            V2_SCHEMA_PATH=os.path.join(storage, "schema.sql"),
            USERDATA_DIR=os.path.join(tmp.name, "userdata"),
            TEMP_DIR=os.path.join(tmp.name, "tmp"),
            LINK2NAS_SINGLE_USER_MODE=self.single_user,
            LOCAL_DOWNLOAD_SPACE_MARGIN_PERCENT=0,
            LOCAL_DOWNLOAD_MIN_FREE_BYTES=0,
        )
        self.repos = build_repositories(self.settings)
        self.users = self.repos.user_repository
        self.jobs = self.repos.job_repository
        self.factory = UserDestinationFactory(self.repos.destination_config_repository, self.users)
        providers = UserProviderFactory(settings=None, provider_config_repository=self.repos.provider_config_repository)
        providers.resolve_provider_for_user = lambda **kw: SimpleNamespace(
            provider=FakeProvider(), provider_config_id=kw["provider_config_id"],
            provider_type="realdebrid", provider_profile_name="p")
        providers.get_provider_for_user = lambda **kw: FakeProvider()
        self.service = JobService(self.jobs, providers, self.factory)
        self.service._links_expired_or_invalid = lambda links: False

        self.queued, self.written = [], []
        self._patch(JobService, "_enqueue_local_download",
                    lambda _s, context, job, destination_config_id: self.queued.append(job.id))
        self._patch(LocalDestination, "send",
                    lambda dest, links, **kw: self.written.append(dest.user_id) or {"destination_path": "x"})

        self._patch(SynologyDestination, "send", lambda dest, links: self.written.append("synology") or {})

        self.user, self.headers = self._make_user()
        self.provider_id = self._make_provider(self.user.id, default=True)
        self.other_provider_id = self._make_provider(self.user.id, default=False)
        self.local = self.make_destination("local", default=True)
        self.app = self._make_app()
        self.client = self.app.test_client()
        self._patch(local_download_worker, "create_app", lambda: self.app)

    def _private_schema(self, dsn):
        if not dsn:
            return ""
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import make_conninfo

        schema = sql.Identifier("test_" + uuid.uuid4().hex)

        def run(statement):
            with psycopg.connect(dsn, autocommit=True) as conn:
                conn.execute(sql.SQL(statement).format(schema))

        run("CREATE SCHEMA {}")
        self.addCleanup(run, "DROP SCHEMA {} CASCADE")
        return make_conninfo(dsn, options=f"-csearch_path={schema.as_string(None)}")

    def _patch(self, target, name, value):
        patcher = patch.object(target, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _make_app(self):
        app = Flask(__name__)
        repos = self.repos
        single = SimpleNamespace(get_or_create_single_user=lambda: self.users.get_by_id(self.user.id))
        app.config.update(
            SETTINGS=self.settings, USER_REPO_V2=self.users, API_TOKEN_REPO_V2=repos.api_token_repository,
            SINGLE_USER_SERVICE_V2=single, JOB_SERVICE_V2=self.service, JOB_REPOSITORY_V2=self.jobs,
            USER_DESTINATION_FACTORY_V2=self.factory,
            DESTINATION_CONFIG_SERVICE_V2=DestinationConfigService(repos.destination_config_repository),
            USER_API_KEY_SERVICE_V2=UserApiKeyService(repos.user_api_key_repository),
            EXTERNAL_CLIENT_SUBMISSION_REPO_V2=repos.external_client_submission_repository,
            PROWLARR_RESULT_CACHE_V2=ProwlarrResultCache(ttl_minutes=5),
            CRYPTO_SERVICE_V2=None,
        )
        for blueprint in (jobs_v2_bp, destinations_v2_bp, settings_v2_bp, prowlarr_search_bp,
                          qbittorrent_compat_v2_bp):
            app.register_blueprint(blueprint)
        return app

    def _make_user(self):
        user = User(
            id=str(uuid.uuid4()), email=f"{uuid.uuid4().hex}@example.invalid", display_name="t",
            role="user", is_active=True, created_at=now(), updated_at=now(),
            email_verification_token=str(uuid.uuid4()), can_use_local_space=True,
        )
        self.users.create(user)
        key = uuid.uuid4().hex
        self.repos.api_token_repository.create(ApiToken(
            id=str(uuid.uuid4()), user_id=user.id, token=key, label="t",
            is_active=True, created_at=now(), updated_at=now()))
        return user, {"X-Api-Key": key}

    def _make_provider(self, user_id, *, default):
        config = ProviderConfig(
            id=str(uuid.uuid4()), user_id=user_id, provider_type="realdebrid",
            name=uuid.uuid4().hex, is_enabled=True, is_default=default,
            encrypted_api_key=None, account_expires_at=None, created_at=now(), updated_at=now())
        self.repos.provider_config_repository.upsert(config)
        return config.id

    def make_destination(self, kind, *, default=False, user_id=None):
        config = DestinationConfig(
            id=str(uuid.uuid4()), user_id=user_id or self.user.id, destination_type=kind,
            name=uuid.uuid4().hex, is_enabled=True, is_default=default,
            config_json=json.dumps({"base_path": "downloads", "synology_url": "https://nas.invalid",
                                    "username": "u"}), created_at=now(), updated_at=now())
        self.repos.destination_config_repository.upsert(config)
        return config

    def set_user(self, **fields):
        user = self.users.get_by_id(self.user.id)
        for name, value in fields.items():
            setattr(user, name, value)
        self.users.update(user)

    def revoke(self):
        self.set_user(can_use_local_space=False)

    def seed(self, status="ready", *, destination=None):
        context = UserContext(user_id=self.user.id, role="user")
        with self.app.app_context():
            job = self.service.create_job(
                context, "magnet", magnet(), provider_config_id=self.provider_id,
                destination_config_id=(destination or self.local).id)
            job.status = status
            job.output_links_json = json.dumps(LINKS)
            job.provider_resource_id = "r1"
            self.jobs.update_full_reset(job)
        return job.id

    def job(self, job_id):
        return self.jobs.get_by_id(self.user.id, job_id)

    def all_jobs(self):
        return self.jobs.list_for_user(self.user.id)

    def post(self, url, **kwargs):
        kwargs.setdefault("headers", self.headers)
        return self.client.post(url, **kwargs)

    def torrent(self):
        return io.BytesIO(b"d4:infod4:name1:a6:lengthi1eee" + uuid.uuid4().bytes), "a.torrent"

    def run_scheduler(self):
        return scheduler_loop._run_jobs_once(self.app, {
            "max_jobs_per_run": 1000000, "auto_refresh_enabled": False, "auto_unrestrict_enabled": False})

    def run_worker(self, job_id):
        local_download_worker.perform_local_download_job(self.user.id, job_id, self.job(job_id).destination_config_id)
