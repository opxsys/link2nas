#!/usr/bin/env python3
"""
Unit tests: the status filter and the control-center counters, per user.

The expected values are computed here the way v3.7.0-beta.9 computed them in
Python, so that moving the work into SQL cannot change them.

Run from project root:
    python3 scripts/tests/unit/test_jobs_sql_filters.py
"""

import os
import sys
import unittest
from collections import Counter
from urllib.parse import quote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jobs_api_fixtures import JobsApiTestCase

from backend.routes_v2.system import system_v2_bp
from backend.services_v2.destination_config_service import DestinationConfigService
from backend.services_v2.provider_config_service import ProviderConfigService

ACTIVE = {"created", "queued", "started", "source_added", "waiting_files_selection",
          "downloading", "downloaded", "ready", "partially_ready"}

# (status, send_to_destination, sent_to_destination), with untidy stored values.
ROWS = [
    ("completed", False, False), ("completed", True, True), ("Completed", True, False),
    (" completed ", False, False), ("failed", True, False), ("FAILED", False, False),
    ("\tfailed\n", False, False), ("ready", True, False), ("Ready", True, True),
    ("downloading", False, True), ("created", False, False), ("partially_ready", True, False),
    ("ÉCHEC", False, False), ("", True, False), ("   ", False, False), ("unknown", False, False),
]

WANTED = [None, "", "completed", "COMPLETED", "  completed\t", "failed", "Failed", "ready",
          "échec", "nothing", " ", "%", "complete_", "completed' OR '1'='1"]


def normalize(status):
    return str(status or "").strip().lower()


class SqlFilterTests(JobsApiTestCase):
    def setUp(self):
        super().setUp()
        self.app.config["PROVIDER_CONFIG_SERVICE_V2"] = ProviderConfigService(self.repos.provider_config_repository)
        self.app.config["DESTINATION_CONFIG_SERVICE_V2"] = DestinationConfigService(
            self.repos.destination_config_repository)
        self.app.register_blueprint(system_v2_bp)

    def account(self, rows):
        nonce, _, headers = self.make_account()
        ids = {}
        for number, (status, send, sent) in enumerate(rows, start=1):
            job_id = self.add_job(nonce, number, status=status, send_to_destination=send,
                                  sent_to_destination=sent)
            ids[job_id] = status
        return ids, headers

    def get(self, url, headers):
        response = self.client.get(url, headers=headers)
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        return response.get_json()

    def test_status_filter(self):
        ids, headers = self.account(ROWS)
        self.account(ROWS)  # another user with the same statuses
        everything = [job["id"] for job in self.get("/api/v2/jobs", headers)]
        self.assertEqual(set(everything), set(ids))
        for wanted in WANTED:
            with self.subTest(wanted=wanted):
                url = "/api/v2/jobs" + ("" if wanted is None else "?status=" + quote(wanted))
                expected = [job_id for job_id in everything
                            if not wanted or normalize(ids[job_id]) == wanted.strip().lower()]
                self.assertEqual([job["id"] for job in self.get(url, headers)], expected)

    def assert_counters(self, rows, headers):
        body = self.get("/api/v2/system/control-center", headers)
        self.assertEqual(body["jobs_total"], len(rows))
        self.assertEqual(body["status_counts"],
                         dict(Counter(str(s or "unknown").strip().lower() for s, _, _ in rows)))
        self.assertEqual(body["jobs_active"], sum(normalize(s) in ACTIVE for s, _, _ in rows))
        self.assertEqual(body["jobs_with_destination_pending"],
                         sum(send and not sent for _, send, sent in rows))

    def test_control_center_counts_only_the_users_jobs(self):
        _, headers = self.account(ROWS)
        _, other_headers = self.account(ROWS[:4])
        _, empty_headers = self.account([])
        self.assert_counters(ROWS, headers)
        self.assert_counters(ROWS[:4], other_headers)
        self.assert_counters([], empty_headers)

    def test_control_center_refuses_a_disabled_account(self):
        nonce, user, headers = self.make_account()
        self.add_job(nonce, 1)
        user.is_active = False
        self.users.update(user)
        self.assertEqual(self.client.get("/api/v2/system/control-center", headers=headers).status_code, 401)


if __name__ == "__main__":
    unittest.main()
