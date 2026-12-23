#!/usr/bin/env python3
"""
Unit tests: local-space permission on every HTTP entry point.

Run from project root:
    python3 scripts/tests/unit/test_destination_permissions.py
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from destination_permission_fixtures import PermissionTestCase, magnet


class RouteRefusalTests(PermissionTestCase):
    def setUp(self):
        super().setUp()
        self.ready = self.seed("ready")
        self.done = self.seed("completed")
        self.revoke()
        self.before = len(self.all_jobs())

    def assert_refused(self, response):
        self.assertEqual(response.status_code, 403, response.get_data(as_text=True))
        self.assertEqual(len(self.all_jobs()), self.before)
        self.assertEqual(self.queued, [])

    def test_send_and_resend_of_stored_local_destination(self):
        for job_id, action in ((self.ready, "send-to-destination"), (self.done, "resend")):
            with self.subTest(action=action):
                self.assert_refused(self.post(f"/api/v2/jobs/{job_id}/{action}", json={}))

    def test_request_parameters_do_not_hide_the_stored_destination(self):
        url = f"/api/v2/jobs/{self.ready}/send-to-destination"
        self.assert_refused(self.post(url, json={"destination_name": "synology"}))

    def test_create(self):
        for extra in ({"destination_config_id": self.local.id}, {"destination_name": "local"},
                      {"send_to_destination": True}):
            with self.subTest(extra=extra):
                body = {"source_type": "magnet", "source_value": magnet(), **extra}
                self.assert_refused(self.post("/api/v2/jobs", json=body))

    def test_torrent_file(self):
        for extra in ({"destination_config_id": self.local.id}, {"send_to_destination": "true"}):
            with self.subTest(extra=extra):
                data = {"file": self.torrent(), **extra}
                self.assert_refused(self.post("/api/v2/jobs/torrent-file", data=data))

    def test_clone(self):
        url = f"/api/v2/jobs/{self.ready}/clone-with-provider"
        for extra in ({}, {"destination_config_id": self.local.id}):
            with self.subTest(extra=extra):
                body = {"provider_config_id": self.other_provider_id, **extra}
                self.assert_refused(self.post(url, json=body))

    def test_prowlarr_default_destination(self):
        item = self.app.config["PROWLARR_RESULT_CACHE_V2"].store_results(
            [{"title": "t", "guid": "g", "magnet_url": magnet()}], self.user.id)[0]
        self.assert_refused(self.post("/api/v2/prowlarr/jobs", json={"result_id": item["result_id"]}))

    def test_qbittorrent_default_destination(self):
        key = self.app.config["USER_API_KEY_SERVICE_V2"].create_for_user(self.user.id, "q", ["qbittorrent:write"])
        raw = key.get("raw_key") or key.get("api_key") or key.get("key")
        for data in ({"urls": magnet()}, {"torrents": self.torrent()}):
            with self.subTest(data=list(data)):
                self.assert_refused(self.post(
                    "/qbittorrent/api/v2/torrents/add", headers={"X-Api-Key": raw}, data=data))

    def test_destination_tests(self):
        self.assert_refused(self.post(f"/api/v2/destinations/{self.local.id}/test"))
        self.assert_refused(self.post("/api/v2/destinations/local/test"))
        self.assert_refused(self.post(
            "/api/v2/settings/destination/test", json={"destination_config_id": self.local.id}))

    def test_old_jobs_and_profile_stay_manageable(self):
        self.assertEqual(self.client.get("/api/v2/jobs", headers=self.headers).status_code, 200)
        self.assertEqual(self.client.get(f"/api/v2/jobs/{self.ready}", headers=self.headers).status_code, 200)
        self.assertEqual(self.client.get("/api/v2/destinations", headers=self.headers).status_code, 200)
        self.assertEqual(self.post(f"/api/v2/jobs/{self.ready}/cancel").status_code, 200)
        self.assertEqual(self.client.delete(f"/api/v2/jobs/{self.done}", headers=self.headers).status_code, 204)
        url = f"/api/v2/destinations/{self.local.id}"
        self.assertEqual(self.client.delete(url, headers=self.headers).status_code, 204)


class SingleUserRefusalTests(RouteRefusalTests):
    single_user = True


class AllowedTests(PermissionTestCase):
    def test_authorized_user_can_send(self):
        job_id = self.seed()
        response = self.post(f"/api/v2/jobs/{job_id}/send-to-destination", json={})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(self.queued, [job_id])

    def test_non_local_creation_needs_no_local_permission(self):
        nas = self.make_destination("synology")
        self.revoke()
        body = {"source_type": "magnet", "source_value": magnet(),
                "destination_config_id": nas.id, "destination_name": "local"}
        response = self.post("/api/v2/jobs", json=body)
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))

    def test_another_user_cannot_use_the_destination(self):
        other, headers = self._make_user()
        self._make_provider(other.id, default=True)
        body = {"source_type": "magnet", "source_value": magnet(), "destination_config_id": self.local.id}
        self.assertEqual(self.post("/api/v2/jobs", json=body, headers=headers).status_code, 400)
        url = f"/api/v2/jobs/{self.seed()}/send-to-destination"
        self.assertEqual(self.post(url, json={}, headers=headers).status_code, 404)


if __name__ == "__main__":
    unittest.main()
