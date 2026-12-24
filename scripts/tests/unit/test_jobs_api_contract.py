#!/usr/bin/env python3
"""
Unit tests: the job API contract, field by field, and isolation between users.

The reference was captured from v3.7.0-beta.9. Run from project root:
    python3 scripts/tests/unit/test_jobs_api_contract.py
L2N_UPDATE_REFERENCE=1 rewrites it: only for a deliberate contract change.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from destination_permission_fixtures import magnet
from jobs_api_fixtures import JobsApiTestCase

REFERENCE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reference", "jobs_api.json")


class ReferenceTests(JobsApiTestCase):
    def test_list_status_filter_and_detail_match_the_reference(self):
        nonce, _, headers = self.make_account()
        job_ids = self.seed_catalogue(nonce)
        urls = ["/api/v2/jobs", "/api/v2/jobs?status=failed", "/api/v2/jobs?status=nothing"]
        urls += [f"/api/v2/jobs/{job_id}" for job_id in job_ids]
        responses = {}
        for url in urls:
            response = self.client.get(url, headers=headers)
            self.assertEqual(response.status_code, 200, url)
            responses[url.replace(nonce, "N")] = json.loads(self.normalize(nonce, response.get_json()))
        actual = json.dumps(responses, sort_keys=True, indent=1) + "\n"
        if os.environ.get("L2N_UPDATE_REFERENCE") == "1":
            os.makedirs(os.path.dirname(REFERENCE), exist_ok=True)
            with open(REFERENCE, "w", encoding="utf-8") as handle:
                handle.write(actual)
        with open(REFERENCE, encoding="utf-8") as handle:
            expected = handle.read()
        self.maxDiff = 4000
        self.assertEqual(actual, expected)


class ActionResponseTests(JobsApiTestCase):
    """Every endpoint that returns a job serializes it like GET does."""

    def assert_like_detail(self, job):
        detail = self.client.get(f"/api/v2/jobs/{job['id']}", headers=self.headers).get_json()
        self.assertEqual(json.dumps(job, sort_keys=True), json.dumps(detail, sort_keys=True))
        self.assertTrue(job["active_provider_configs"])
        self.assertTrue(job["active_real_destination_configs"])

    def ok(self, response):
        self.assertIn(response.status_code, (200, 201), response.get_data(as_text=True))
        return response.get_json()

    def test_create(self):
        body = {"source_type": "magnet", "source_value": magnet()}
        self.assert_like_detail(self.ok(self.post("/api/v2/jobs", json=body)))

    def test_bulk(self):
        body = {"source_value": "\n".join([magnet(), magnet()])}
        results = self.ok(self.post("/api/v2/jobs/bulk", json=body))["jobs"]
        self.assertEqual(len(results), 2)
        for result in results:
            self.assert_like_detail(result["job"])

    def test_torrent_file(self):
        data = {"file": self.torrent()}
        self.assert_like_detail(self.ok(self.post("/api/v2/jobs/torrent-file", data=data))["job"])

    def test_clone_cancel_and_send(self):
        ready = self.seed("ready")
        body = {"provider_config_id": self.other_provider_id}
        self.assert_like_detail(self.ok(self.post(f"/api/v2/jobs/{ready}/clone-with-provider", json=body))["job"])
        self.assert_like_detail(self.ok(self.post(f"/api/v2/jobs/{ready}/send-to-destination", json={})))
        other = self.seed("ready")
        self.assert_like_detail(self.ok(self.post(f"/api/v2/jobs/{other}/cancel")))


class IsolationTests(JobsApiTestCase):
    def test_users_only_see_their_own_jobs_and_profiles(self):
        first, _, first_headers = self.make_account()
        second, _, second_headers = self.make_account()
        first_ids = self.seed_catalogue(first)
        self.seed_catalogue(second)
        for nonce, headers, other in ((first, first_headers, second), (second, second_headers, first)):
            text = self.client.get("/api/v2/jobs", headers=headers).get_data(as_text=True)
            self.assertIn(nonce, text)
            self.assertNotIn(other, text)
        response = self.client.get(f"/api/v2/jobs/{first_ids[0]}", headers=second_headers)
        self.assertEqual(response.status_code, 404)

    def test_disabled_and_expired_accounts_are_refused(self):
        nonce, user, headers = self.make_account()
        job_id = self.seed_catalogue(nonce)[0]
        for change in ({"is_active": False}, {"is_active": True, "account_expires_at": "2020-01-01T00:00:00+00:00"}):
            for name, value in change.items():
                setattr(user, name, value)
            self.users.update(user)
            for url in ("/api/v2/jobs", f"/api/v2/jobs/{job_id}"):
                with self.subTest(change=change, url=url):
                    self.assertEqual(self.client.get(url, headers=headers).status_code, 401)

    def test_a_profile_change_is_visible_on_the_next_request(self):
        nonce, user, headers = self.make_account()
        self.seed_catalogue(nonce)
        before = self.client.get("/api/v2/jobs", headers=headers).get_json()
        profiles = self.repos.provider_config_repository
        config = profiles.get_by_id(user.id, f"{nonce}-p-ad")
        config.is_enabled = False
        profiles.upsert(config)
        after = self.client.get("/api/v2/jobs", headers=headers).get_json()
        self.assertEqual(len(before[0]["active_provider_configs"]), 2)
        self.assertEqual(len(after[0]["active_provider_configs"]), 1)


if __name__ == "__main__":
    unittest.main()
