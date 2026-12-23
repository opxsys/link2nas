#!/usr/bin/env python3
"""
Unit tests: the "active" flag of GET /api/v2/jobs/page, which sets how fast the
pages poll.

Run from project root:
    python3 scripts/tests/unit/test_jobs_activity.py
"""

import os
import sys
import unittest
from datetime import UTC, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jobs_api_fixtures import JobsApiTestCase


def ago(**delta) -> str:
    return (datetime.now(UTC) - timedelta(**delta)).isoformat()


class ActivityTests(JobsApiTestCase):
    def setUp(self):
        super().setUp()
        self.nonce, self.account_user, self.headers = self.make_account()
        self.number = 0

    def job(self, nonce=None, **values):
        self.number += 1
        values.setdefault("updated_at", ago(days=2))
        return self.add_job(nonce or self.nonce, self.number, **values)

    def active(self, query="", headers=None) -> bool:
        response = self.client.get(f"/api/v2/jobs/page?{query}", headers=headers or self.headers)
        self.assertEqual(response.status_code, 200)
        return response.get_json()["active"]

    def alone(self, **values) -> bool:
        """The flag for an account holding this one job."""
        self.nonce, self.account_user, self.headers = self.make_account()
        self.job(**values)
        return self.active()

    def test_nothing_to_follow(self):
        self.assertFalse(self.active())
        for status in ("completed", "failed", "cancelled", "ready"):
            with self.subTest(status=status):
                self.assertFalse(self.alone(status=status, updated_at=ago(seconds=1)))
        self.assertFalse(self.alone(status="completed", destination_status="sent"))

    def test_jobs_that_move_on_their_own_however_old(self):
        for values in ({"status": "queued"}, {"status": "downloading"}, {"status": "started"},
                       {"status": "source_added"}, {"status": "sending"}, {"status": "cancel_requested"},
                       {"status": "ready", "destination_status": "queued"},
                       {"status": "completed", "destination_status": "downloading"}):
            with self.subTest(values=values):
                self.assertTrue(self.alone(**values))

    def test_jobs_waiting_to_be_picked_up_count_only_for_a_while(self):
        pending = {"status": "ready", "send_to_destination": True, "sent_to_destination": False}
        for values in ({"status": "created"}, {"status": "waiting_files_selection"},
                       {"status": "partially_ready"}, pending,
                       {**pending, "destination_status": "pending"}):
            with self.subTest(values=values):
                self.assertTrue(self.alone(**values, updated_at=ago(minutes=9)))
                self.assertFalse(self.alone(**values, updated_at=ago(minutes=11)))
        for over in ({"sent_to_destination": True}, {"destination_status": "failed"},
                     {"destination_status": "cancelled"}, {"send_to_destination": False}):
            with self.subTest(over=over):
                self.assertFalse(self.alone(**{**pending, **over}, updated_at=ago(seconds=1)))

    def test_over_every_job_whatever_the_page_shows_and_only_the_callers(self):
        self.job(status="downloading")
        for query in ("q=nothing-matches", "status=failed", "page=9"):
            self.assertTrue(self.active(query), query)
        other, _user, headers = self.make_account()
        self.job(other, status="completed")
        self.assertFalse(self.active(headers=headers))


if __name__ == "__main__":
    unittest.main()
