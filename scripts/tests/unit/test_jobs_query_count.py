#!/usr/bin/env python3
"""
Unit tests: the number of SQL statements of the job API does not grow with the jobs.

Run from project root:
    python3 scripts/tests/unit/test_jobs_query_count.py
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from destination_permission_fixtures import magnet
from jobs_api_fixtures import JobsApiTestCase

from backend.services_v2.destination_factory import UserDestinationFactory
from backend.services_v2.provider_factory import UserProviderFactory

# token, user, job(s), provider profiles, destination profiles
READ_STATEMENTS = 5
# a status filter first reads which statuses are stored
FILTERED_STATEMENTS = READ_STATEMENTS + 1


class QueryCountTests(JobsApiTestCase):
    def statements_for(self, url, headers):
        with self.count_statements() as statements:
            response = self.client.get(url, headers=headers)
        self.assertEqual(response.status_code, 200)
        return len(statements)

    def test_list_is_constant(self):
        nonce, _, headers = self.make_account()
        counts, total = [], 0
        for size in (1, 10, 60):
            while total < size:
                total += 1
                self.add_job(nonce, total)
            counts.append(self.statements_for("/api/v2/jobs", headers))
            counts.append(self.statements_for("/api/v2/jobs?status=completed", headers))
        self.assertEqual(counts, [READ_STATEMENTS, FILTERED_STATEMENTS] * 3)

    def test_detail(self):
        nonce, _, headers = self.make_account()
        job_id = self.add_job(nonce, 1)
        self.assertEqual(self.statements_for(f"/api/v2/jobs/{job_id}", headers), READ_STATEMENTS)

    def test_bulk_response_reads_the_profiles_once(self):
        # Creating a job resolves profiles on its own; these two methods are only
        # used to serialize the response.
        def profile_reads(lines):
            body = {"source_value": "\n".join(magnet() for _ in range(lines))}
            with patch.object(UserProviderFactory, "list_enabled_provider_configs_for_user",
                              autospec=True, return_value=[]) as providers, \
                 patch.object(UserDestinationFactory, "list_enabled_destination_configs_for_user",
                              autospec=True, return_value=[]) as destinations:
                self.assertEqual(self.post("/api/v2/jobs/bulk", json=body).status_code, 201)
            return providers.call_count, destinations.call_count

        self.assertEqual(profile_reads(1), (1, 1))
        self.assertEqual(profile_reads(5), (1, 1))


if __name__ == "__main__":
    unittest.main()
