#!/usr/bin/env python3
"""
Unit tests: GET /api/v2/jobs/day-counts, compared with what the Dashboard used to
compute in the browser from the whole list.

Run from project root:
    python3 scripts/tests/unit/test_jobs_day_counts.py
"""

import os
import sys
import unittest
from datetime import UTC, date, datetime, time, timedelta
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jobs_api_fixtures import JobsApiTestCase

# (zone, day): ordinary days, 23 and 25 hour days, midnights skipped or repeated,
# offsets that are not whole hours, and the far ends of the world.
DAYS = [
    ("UTC", date(2026, 6, 15)),
    ("Europe/Paris", date(2026, 3, 29)), ("Europe/Paris", date(2026, 10, 25)),
    ("America/Santiago", date(2026, 9, 6)), ("America/Santiago", date(2026, 4, 4)),
    ("America/Havana", date(2026, 11, 1)),
    ("Asia/Kolkata", date(2026, 1, 1)), ("Australia/Lord_Howe", date(2026, 10, 4)),
    ("Pacific/Kiritimati", date(2026, 12, 31)), ("Pacific/Pago_Pago", date(2026, 3, 1)),
]


def start_of(zone: str, day: date) -> datetime:
    """The first instant of the local day, as the browser's `new Date(y, m, d)`."""
    return datetime.combine(day, time(), ZoneInfo(zone)).astimezone(UTC)


class DayCountsCase(JobsApiTestCase):
    def setUp(self):
        super().setUp()
        self.nonce, self.account_user, self.headers = self.make_account()
        self.number = 0

    def job(self, nonce=None, **values):
        self.number += 1
        return self.add_job(nonce or self.nonce, self.number, **values)

    def counts(self, since, until, status=200, headers=None):
        response = self.client.get("/api/v2/jobs/day-counts?" + urlencode({"since": since, "until": until}),
                                   headers=headers or self.headers)
        self.assertEqual(response.status_code, status, response.get_data(as_text=True))
        return response.get_json()

    def previous_dashboard(self, zone, day):
        """The removed code of DashboardMetrics, applied to GET /api/v2/jobs."""
        jobs = self.client.get("/api/v2/jobs", headers=self.headers).get_json()

        def is_today(value):
            return bool(value) and datetime.fromisoformat(value).astimezone(ZoneInfo(zone)).date() == day

        return {"completed": sum(is_today(j["completed_at"]) for j in jobs),
                "failed": sum(j["status"] == "failed" and is_today(j["updated_at"]) for j in jobs)}


class DayCountsTests(DayCountsCase):
    def test_same_numbers_as_the_previous_dashboard_around_every_midnight(self):
        instants = set()
        for zone, day in DAYS:
            for edge in (start_of(zone, day), start_of(zone, day + timedelta(days=1))):
                for delta in (-timedelta(seconds=1), -timedelta(microseconds=1), timedelta(),
                              timedelta(microseconds=1), timedelta(seconds=1)):
                    instants.add(edge + delta)
            instants.add(start_of(zone, day) + timedelta(hours=12))
        for instant in sorted(instants):
            stamp = instant.isoformat()
            self.job(status="completed", completed_at=stamp)
            self.job(status="failed", updated_at=stamp)
        for zone, day in DAYS:
            with self.subTest(zone=zone, day=day):
                got = self.counts(start_of(zone, day).isoformat(),
                                  start_of(zone, day + timedelta(days=1)).isoformat())
                self.assertEqual(got, self.previous_dashboard(zone, day))
                self.assertGreater(got["completed"], 0)

    def test_what_is_counted(self):
        stamp = "2026-05-05T12:00:00+00:00"
        self.job(status="completed", completed_at=stamp)
        self.job(status="cancelled", completed_at=stamp)  # any status: the date decides
        self.job(status="completed", completed_at=None, updated_at=stamp)
        self.job(status="failed", updated_at=stamp)
        for near_miss in (" failed", "Failed", "completed"):  # the card compared exactly
            self.job(status=near_miss, updated_at=stamp)
        got = self.counts("2026-05-05T00:00:00.000Z", "2026-05-06T00:00:00.000Z")
        self.assertEqual(got, {"completed": 2, "failed": 1})
        self.assertEqual(self.counts("2026-05-05T02:00:00+02:00", "2026-05-06T02:00:00+02:00"), got)

    def test_only_the_callers_jobs(self):
        other, _user, other_headers = self.make_account()
        stamp = "2026-05-05T12:00:00+00:00"
        self.job(status="failed", updated_at=stamp, completed_at=stamp)
        for _ in range(2):
            self.job(other, status="failed", updated_at=stamp, completed_at=stamp)
        bounds = ("2026-05-05T00:00:00+00:00", "2026-05-06T00:00:00+00:00")
        self.assertEqual(self.counts(*bounds), {"completed": 1, "failed": 1})
        self.assertEqual(self.counts(*bounds, headers=other_headers), {"completed": 2, "failed": 2})

    def test_refused_requests(self):
        good = "2026-05-05T00:00:00+00:00"
        for since, until in (("", good), (good, ""), (good, good), ("2026-05-06T00:00:00+00:00", good),
                             ("2026-05-05", good), ("2026-05-05T00:00:00", good), ("' OR 1=1 --", good),
                             ("0001-01-01T00:00:00+05:00", good), ("x" * 5000, good)):
            with self.subTest(since=since[:30], until=until):
                self.assertIn("error", self.counts(since, until, status=400))
        self.assertEqual(self.client.get("/api/v2/jobs/day-counts").status_code, 401)
        self.account_user.is_active = False
        self.users.update(self.account_user)
        self.counts(good, "2026-05-06T00:00:00+00:00", status=401)


if __name__ == "__main__":
    unittest.main()
