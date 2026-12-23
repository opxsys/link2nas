#!/usr/bin/env python3
"""
Unit tests: disabled and expired accounts get no new send, to any destination.

Run from project root:
    python3 scripts/tests/unit/test_destination_account_state.py
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from destination_permission_fixtures import PermissionTestCase

DISABLED = {"is_active": False}
EXPIRED = {"account_expires_at": "2000-01-01T00:00:00+00:00"}
RESTORED = {"is_active": True, "account_expires_at": None}
BLOCKED_STATES = (("disabled", DISABLED), ("expired", EXPIRED))


class AccountStateTests(PermissionTestCase):
    def destinations(self):
        return (("local", self.local), ("synology", self.make_destination("synology")))

    def assert_refused_job(self, job_id, state):
        job = self.job(job_id)
        self.assertEqual((job.status, job.destination_status), ("ready", "failed"))
        self.assertEqual(job.destination_message_key, f"destination.message.account.{state}")
        self.assertEqual((self.queued, self.written), ([], []))

    def test_scheduler_sends_nothing_and_does_not_retry(self):
        for kind, destination in self.destinations():
            for state, fields in BLOCKED_STATES:
                with self.subTest(kind=kind, state=state):
                    self.set_user(**RESTORED)
                    job_id = self.seed(destination=destination)
                    self.set_user(**fields)
                    self.run_scheduler()
                    first = self.job(job_id).destination_last_attempt
                    self.run_scheduler()
                    self.assertEqual(self.job(job_id).destination_last_attempt, first)
                    self.assert_refused_job(job_id, state)

    def test_worker_refuses_a_pending_download(self):
        for state, fields in BLOCKED_STATES:
            with self.subTest(state=state):
                self.set_user(**RESTORED)
                job_id = self.seed()
                self.post(f"/api/v2/jobs/{job_id}/send-to-destination", json={})
                self.queued.clear()
                self.set_user(**fields)
                self.run_worker(job_id)
                self.assert_refused_job(job_id, state)

    def test_restored_account_can_send_the_same_job_again(self):
        for kind, destination in self.destinations():
            with self.subTest(kind=kind):
                job_id = self.seed(destination=destination)
                self.set_user(**DISABLED)
                self.run_scheduler()
                self.set_user(**RESTORED)
                response = self.post(f"/api/v2/jobs/{job_id}/send-to-destination", json={})
                self.assertEqual(response.status_code, 200, response.get_data(as_text=True))

    def test_unreadable_account_sends_nothing_to_a_remote_destination(self):
        job_id = self.seed(destination=self.make_destination("synology"))
        with patch.object(self.users, "get_by_id", side_effect=OSError("db down")):
            self.run_scheduler()
        self.assertEqual(self.written, [])
        self.assertNotEqual(self.job(job_id).destination_status, "failed")


class SingleUserAccountStateTests(AccountStateTests):
    single_user = True


if __name__ == "__main__":
    unittest.main()
