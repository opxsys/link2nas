#!/usr/bin/env python3
"""
Unit tests: job state after a refusal in automatic paths, and recovery.

Run from project root:
    python3 scripts/tests/unit/test_destination_permission_states.py
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from destination_permission_fixtures import PermissionTestCase, magnet

NOT_ALLOWED = "destination.message.local.not_allowed"


class AutomaticPathTests(PermissionTestCase):
    def state(self, job_id):
        job = self.job(job_id)
        return job.status, job.destination_status, job.destination_message_key

    def test_scheduler_refuses_once_and_does_not_retry(self):
        job_id = self.seed()
        self.revoke()
        self.run_scheduler()
        self.assertEqual(self.state(job_id), ("ready", "failed", NOT_ALLOWED))
        first = self.job(job_id).destination_last_attempt
        self.run_scheduler()
        self.assertEqual(self.job(job_id).destination_last_attempt, first)
        self.assertEqual(self.queued, [])

    def test_refresh_succeeds_and_only_the_send_is_refused(self):
        job_id = self.seed("downloading")
        self.revoke()

        def unrestrict(context, ident):
            job = self.job(ident)
            job.status = "ready"
            self.jobs.update_full_reset(job)
            return job

        with patch.object(self.service, "unrestrict_job", unrestrict):
            response = self.post(f"/api/v2/jobs/{job_id}/refresh")
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(self.state(job_id), ("ready", "failed", NOT_ALLOWED))

    def test_pending_download_is_refused_by_the_worker(self):
        job_id = self.seed()
        self.post(f"/api/v2/jobs/{job_id}/send-to-destination", json={})
        self.revoke()
        self.run_worker(job_id)
        self.assertEqual(self.written, [])
        self.assertEqual(self.state(job_id), ("ready", "failed", NOT_ALLOWED))

    def test_permission_is_read_again_just_before_writing(self):
        job_id = self.seed()
        self.post(f"/api/v2/jobs/{job_id}/send-to-destination", json={})
        original = self.jobs.update_destination_state

        def revoke_once_downloading(job):
            original(job)
            if job.destination_status == "downloading":
                self.revoke()

        with patch.object(self.jobs, "update_destination_state", revoke_once_downloading):
            self.run_worker(job_id)
        self.assertEqual(self.written, [])
        self.assertEqual(self.job(job_id).destination_status, "failed")

    def test_running_download_is_left_alone(self):
        job_id = self.seed()
        job = self.job(job_id)
        job.destination_status = "downloading"
        self.jobs.update_destination_state(job)
        self.revoke()
        response = self.post(f"/api/v2/jobs/{job_id}/send-to-destination", json={})
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.job(job_id).destination_status, "downloading")

    def test_unavailable_database_never_authorizes_and_is_not_final(self):
        job_id = self.seed()
        with patch.object(self.users, "get_by_id", side_effect=OSError("db down")):
            self.run_scheduler()
        self.assertEqual(self.queued, [])
        self.assertNotEqual(self.job(job_id).destination_status, "failed")
        self.run_scheduler()
        self.assertEqual(self.queued, [job_id])

    def test_unavailable_database_returns_a_queued_download_to_pending(self):
        job_id = self.seed()
        self.post(f"/api/v2/jobs/{job_id}/send-to-destination", json={})
        with patch.object(self.users, "get_by_id", side_effect=OSError("db down")):
            self.run_worker(job_id)
        self.assertEqual(self.written, [])
        self.assertEqual(self.job(job_id).destination_status, "pending")

    def test_restored_permission_allows_manual_retry_of_the_same_job(self):
        job_id = self.seed()
        self.revoke()
        self.run_scheduler()
        self.set_user(can_use_local_space=True)
        count = len(self.all_jobs())
        response = self.post(f"/api/v2/jobs/{job_id}/send-to-destination", json={})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.run_worker(job_id)
        self.assertEqual(self.written, [self.user.id])
        self.assertEqual(self.job(job_id).destination_status, "sent")
        self.assertEqual(len(self.all_jobs()), count)

    def test_revocation_during_bulk_send_does_not_fail_the_job(self):
        def revoke_on_start(context, ident):
            job = self.job(ident)
            job.status = "ready"
            job.output_links_json = '[{"url":"https://example.invalid/f","filesize":1}]'
            self.jobs.update_full_reset(job)
            self.revoke()
            return job

        with patch.object(self.service, "start_job", revoke_on_start):
            response = self.post("/api/v2/jobs/bulk", json={
                "source_value": magnet(), "auto_start": True, "send_to_destination": True})
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        self.assertEqual(self.all_jobs()[0].status, "ready")
        self.assertEqual(self.queued, [])


class SingleUserAutomaticPathTests(AutomaticPathTests):
    single_user = True


if __name__ == "__main__":
    unittest.main()
