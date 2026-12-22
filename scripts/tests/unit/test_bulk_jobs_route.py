#!/usr/bin/env python3
"""
Unit tests: POST /api/v2/jobs/bulk, as used by the magnet: protocol handler.

Covers local-space permission, default configuration resolution, deduplication,
and that multiline bulk submission still works.

Run from project root:
    python3 scripts/tests/unit/test_bulk_jobs_route.py
"""

import os
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from flask import Flask

from backend.routes_v2.jobs import jobs_v2_bp
from backend.services_v2.destination_factory import UserDestinationFactory
from backend.services_v2.job_service import JobService
from backend.services_v2.provider_factory import UserProviderFactory
from backend.services_v2.user_context import UserContext

MAGNET = "magnet:?xt=urn:btih:" + "a" * 40
OTHER = "magnet:?xt=urn:btih:" + "b" * 40


class MemoryJobs:
    def __init__(self):
        self.jobs = []

    def create(self, job):
        self.jobs.append(job)

    def get_existing_by_source(self, user_id, source_type, source_value, provider_config_id=None, provider_name=None):
        for job in reversed(self.jobs):
            if (job.user_id, job.source_type, job.source_value, job.provider_config_id) == (
                user_id, source_type, source_value, provider_config_id,
            ):
                return job
        return None

    def get_by_id(self, user_id, job_id):
        return next((j for j in self.jobs if j.id == job_id and j.user_id == user_id), None)

    def update_status_state(self, job):
        pass


def _config(kind, ident, *, is_default=True, is_enabled=True):
    return SimpleNamespace(
        id=ident, name=ident, provider_type=kind, destination_type=kind,
        is_default=is_default, is_enabled=is_enabled, config_json="{}",
    )


def _repo(configs):
    repo = MagicMock()
    repo.list_for_user.return_value = configs
    repo.get_by_id.side_effect = lambda _user, ident: next((c for c in configs if c.id == ident), None)
    return repo


class BulkRouteTests(unittest.TestCase):
    def setUp(self):
        context = UserContext(user_id="user-1", role="user")
        for module in ("create_routes", "serialization"):
            patcher = patch(
                f"backend.routes_v2.jobs_support.{module}.get_user_context",
                return_value=context,
            )
            patcher.start()
            self.addCleanup(patcher.stop)

    def _client(self, *, providers=None, destinations=None, local_space=False):
        providers = [_config("realdebrid", "prov-1")] if providers is None else providers
        destinations = [_config("local", "dest-1")] if destinations is None else destinations

        self.jobs = MemoryJobs()
        user_repo = MagicMock()
        user_repo.get_by_id.return_value = SimpleNamespace(
            can_use_local_space=local_space, is_active=True, account_expires_at=None)
        destination_factory = UserDestinationFactory(_repo(destinations), user_repo)
        service = JobService(
            job_repository=self.jobs,
            provider_factory=UserProviderFactory(settings=None, provider_config_repository=_repo(providers)),
            destination_factory=destination_factory,
        )
        service.start_job = MagicMock(side_effect=lambda _ctx, job_id: next(j for j in self.jobs.jobs if j.id == job_id))
        self.service = service

        destination_service = MagicMock()
        destination_service.get_destination_config.side_effect = (
            lambda _ctx, destination_config_id: next((c for c in destinations if c.id == destination_config_id), None)
        )

        app = Flask(__name__)
        app.config.update(
            JOB_SERVICE_V2=service,
            DESTINATION_CONFIG_SERVICE_V2=destination_service,
            USER_REPO_V2=user_repo,
            USER_DESTINATION_FACTORY_V2=destination_factory,
            SETTINGS=SimpleNamespace(USERDATA_DIR="/tmp/unused"),
        )
        app.register_blueprint(jobs_v2_bp)
        return app.test_client()

    def _post(self, client, **extra):
        body = {"source_value": MAGNET, "auto_start": True, "send_to_destination": True, **extra}
        return client.post("/api/v2/jobs/bulk", json=body)

    def test_default_local_destination_without_permission_is_refused(self):
        response = self._post(self._client(local_space=False))
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.jobs.jobs, [])

    def test_explicit_local_destination_without_permission_is_refused(self):
        client = self._client(local_space=False)
        for extra in ({"destination_config_id": "dest-1"}, {"destination_name": "local"}):
            with self.subTest(extra=extra):
                self.assertEqual(self._post(client, send_to_destination=False, **extra).status_code, 403)
        self.assertEqual(self.jobs.jobs, [])

    def test_defaults_are_used_when_permission_is_granted(self):
        response = self._post(self._client(local_space=True))
        self.assertEqual(response.status_code, 201, response.get_json())
        job = self.jobs.jobs[0]
        self.assertEqual((job.provider_config_id, job.destination_config_id), ("prov-1", "dest-1"))
        self.service.start_job.assert_called_once()

    def test_non_local_destination_needs_no_local_permission(self):
        client = self._client(destinations=[_config("synology", "nas-1")], local_space=False)
        with patch.object(
            UserDestinationFactory, "resolve_destination_for_user",
            return_value=SimpleNamespace(config=True, destination_config_id="nas-1"),
        ):
            self.assertEqual(self._post(client).status_code, 201)

    def test_missing_default_provider(self):
        client = self._client(providers=[], local_space=True)
        response = self._post(client)
        self.assertEqual(response.status_code, 400)
        self.assertIn("provider config", response.get_json()["error"])

    def test_missing_default_destination(self):
        response = self._post(self._client(destinations=[], local_space=True))
        self.assertEqual(response.status_code, 400)
        self.assertIn("destination config", response.get_json()["error"])
        self.assertEqual(self.jobs.jobs, [])

    def test_duplicate_is_reused_and_not_restarted(self):
        client = self._client(local_space=True)
        self._post(client)
        self.jobs.jobs[0].status = "failed"
        item = self._post(client).get_json()["jobs"][0]
        self.assertTrue(item["reused"])
        self.assertEqual(item["job"]["status"], "failed")
        self.assertEqual(len(self.jobs.jobs), 1)
        self.service.start_job.assert_called_once()

    def test_multiline_bulk_still_creates_one_job_per_line(self):
        response = self._post(self._client(local_space=True), source_value=f"{MAGNET}\n{OTHER}")
        self.assertEqual(response.status_code, 201, response.get_json())
        self.assertEqual(len(response.get_json()["jobs"]), 2)


if __name__ == "__main__":
    unittest.main()
