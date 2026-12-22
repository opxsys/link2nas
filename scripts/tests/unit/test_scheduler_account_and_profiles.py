#!/usr/bin/env python3
"""
Unit tests: scheduler provider calls for blocked accounts, and jobs whose
destination profile no longer exists.

Run from project root:
    python3 scripts/tests/unit/test_scheduler_account_and_profiles.py
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from destination_permission_fixtures import PermissionTestCase
from backend.services_v2 import scheduler_loop

DISABLED = {"is_active": False}
EXPIRED = {"account_expires_at": "2000-01-01T00:00:00+00:00"}
RESTORED = {"is_active": True, "account_expires_at": None}
DELETED = "destination.message.config_not_found"


class ProviderCallTests(PermissionTestCase):
    def run_provider_phase(self, max_jobs=1000000):
        calls = []
        with patch.object(self.service, "refresh_job", lambda ctx, job_id: calls.append(job_id)), \
                patch.object(self.service, "unrestrict_job", lambda ctx, job_id: calls.append(job_id)):
            scheduler_loop._run_jobs_once(self.app, {"max_jobs_per_run": max_jobs})
        return calls

    def test_no_provider_call_for_a_blocked_account_and_resume_afterwards(self):
        for state, fields in (("disabled", DISABLED), ("expired", EXPIRED)):
            with self.subTest(state=state):
                self.set_user(**RESTORED)
                ids = [self.seed("downloading"), self.seed("downloaded")]
                before = [self.job(i) for i in ids]
                self.set_user(**fields)
                self.assertEqual(set(self.run_provider_phase()) & set(ids), set())
                self.assertEqual([self.job(i) for i in ids], before)  # untouched
                self.set_user(**RESTORED)
                self.assertTrue(set(ids) <= set(self.run_provider_phase()))

    def test_blocked_jobs_do_not_take_the_batch_slots_of_other_users(self):
        self.seed("downloading")
        self.set_user(**DISABLED)
        other, _ = self._make_user()
        blocked_user, self.user = self.user, other
        self.provider_id = self._make_provider(other.id, default=True)
        self.local = self.make_destination("local", default=True)
        job_id = self.seed("downloading")
        self.assertNotEqual(other.id, blocked_user.id)
        self.assertIn(job_id, self.run_provider_phase(max_jobs=1))

    def test_unreadable_account_means_no_provider_call(self):
        job_id = self.seed("downloading")
        with patch.object(self.users, "get_by_id", side_effect=OSError("db down")):
            self.assertNotIn(job_id, self.run_provider_phase())
        self.assertIn(job_id, self.run_provider_phase())


class MissingProfileTests(PermissionTestCase):
    def queue(self, status="ready"):
        job_id = self.seed(status)
        action = "resend" if status == "completed" else "send-to-destination"
        response = self.post(f"/api/v2/jobs/{job_id}/{action}", json={})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        return job_id

    def delete_profile(self):
        self.repos.destination_config_repository.delete(self.user.id, self.local.id)

    def assert_failed(self, job_id, key=DELETED):
        job = self.job(job_id)
        self.assertEqual((job.destination_status, job.destination_message_key), ("failed", key))
        self.assertTrue(job.destination_message)
        self.assertEqual(self.written, [])

    def test_worker_fails_a_download_whose_profile_was_deleted(self):
        job_id = self.queue()
        self.delete_profile()
        self.run_worker(job_id)
        self.assert_failed(job_id)
        self.assertEqual(self.job(job_id).status, "ready")

    def test_worker_fails_a_download_whose_profile_was_disabled(self):
        job_id = self.queue()
        self.local.is_enabled = False
        self.repos.destination_config_repository.upsert(self.local)
        self.run_worker(job_id)
        self.assert_failed(job_id, "destination.message.config_disabled")

    def test_scheduler_repairs_jobs_already_stuck_in_the_queue(self):
        job_ids = [self.queue(), self.queue("completed")]
        self.delete_profile()
        self.run_scheduler()
        for job_id in job_ids:
            self.assert_failed(job_id)

    def test_scheduler_leaves_queued_jobs_with_an_existing_profile(self):
        job_id = self.queue()
        self.run_scheduler()
        self.assertEqual(self.job(job_id).destination_status, "queued")

    def test_pending_job_with_a_deleted_profile_is_not_retried_forever(self):
        job_id = self.seed()
        self.delete_profile()
        self.run_scheduler()
        self.assert_failed(job_id)
        first = self.job(job_id).destination_last_attempt
        self.run_scheduler()
        self.assertEqual(self.job(job_id).destination_last_attempt, first)

    def test_temporary_database_failure_fails_nothing(self):
        job_id = self.queue()
        repo = self.repos.destination_config_repository
        with patch.object(repo, "get_by_id", side_effect=OSError("db down")):
            self.run_scheduler()
            self.assertEqual(self.job(job_id).destination_status, "queued")
            self.run_worker(job_id)
        self.assertEqual(self.job(job_id).destination_status, "pending")
        self.assertEqual(self.written, [])


if __name__ == "__main__":
    unittest.main()
