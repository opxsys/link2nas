#!/usr/bin/env python3
"""
Unit tests: a session ends after the configured time without user activity.

Run from project root:
    python3 scripts/tests/unit/test_session_inactivity.py
"""

import os
import sys
import unittest
from datetime import UTC, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jobs_api_fixtures import JobsApiTestCase

from backend.routes_v2._context import ApiAuthError
from backend.routes_v2.auth import auth_v2_bp
from backend.storage import session_migration

WEB = {"X-Link2NAS-Client": "web"}


class Delay:
    def __init__(self, minutes):
        self.minutes = minutes

    def get_session_inactivity_minutes(self):
        return self.minutes


class SessionInactivityTests(JobsApiTestCase):
    def setUp(self):
        super().setUp()
        # As app.py does.
        self.app.register_blueprint(auth_v2_bp)
        self.app.register_error_handler(ApiAuthError, lambda error: ({"error": error.message}, 401))
        self.nonce, self.account_user, self.headers = self.make_account()
        self.tokens = self.repos.api_token_repository

    def token(self, nonce=None):
        return self.tokens.list_for_user(f"{nonce or self.nonce}-user")[0]

    def idle(self, minutes, nonce=None):
        at = (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat()
        self.tokens.touch(f"{nonce or self.nonce}-token-id", at)
        return at

    def get(self, extra=None, headers=None):
        return self.client.get("/api/v2/jobs", headers={**(headers or self.headers), **(extra or {})})

    def report(self):
        return self.client.post("/api/v2/auth/activity", headers={**self.headers, **WEB})

    def test_an_idle_session_is_refused_and_stays_closed(self):
        self.idle(31)
        response = self.get(WEB)
        self.assertEqual((response.status_code, response.get_json()), (401, {"error": "session_expired"}))
        self.assertFalse(self.token().is_active)
        self.assertEqual(self.report().status_code, 401)

    def test_neither_a_gesture_nor_a_script_brings_an_expired_session_back(self):
        for send in (self.report, self.get):
            with self.subTest(send=send.__name__):
                nonce, _, self.headers = self.make_account()
                self.idle(31, nonce)
                self.assertEqual(send().status_code, 401)
                self.assertFalse(self.token(nonce).is_active)

    def test_requests_of_the_web_interface_do_not_extend_the_session(self):
        at = self.idle(29)
        for _ in range(3):
            self.assertEqual(self.get(WEB).status_code, 200)
        self.assertEqual(self.token().last_activity_at, at)

    def test_a_reported_gesture_extends_it(self):
        at = self.idle(29)
        self.assertEqual(self.report().status_code, 204)
        self.assertGreater(self.token().last_activity_at, at)

    def test_a_script_is_active_whenever_it_calls(self):
        at = self.idle(29)
        self.assertEqual(self.get().status_code, 200)
        self.assertGreater(self.token().last_activity_at, at)

    def test_the_setting_applies_at_once(self):
        self.app.config["APP_SETTINGS_SERVICE_V2"] = Delay(60)
        self.idle(45)
        self.assertEqual(self.get(WEB).status_code, 200)
        self.app.config["APP_SETTINGS_SERVICE_V2"] = Delay(10)
        self.assertEqual(self.get(WEB).status_code, 401)

    def test_one_session_does_not_keep_another_alive(self):
        other, _, headers = self.make_account()
        self.idle(31)
        self.assertEqual(self.get(headers=headers).status_code, 200)
        self.assertEqual(self.get().status_code, 401)
        self.assertTrue(self.token(other).is_active)

    def test_a_token_without_activity_counts_from_its_creation(self):
        self.assertIsNone(self.token().last_activity_at)
        self.assertEqual(self.get(WEB).status_code, 200)

    def test_a_gesture_is_accepted_while_a_password_change_is_due(self):
        self.account_user.force_password_change = True
        self.users.update(self.account_user)
        self.assertEqual(self.report().status_code, 204)

    def test_the_migration_runs_again_without_touching_sessions(self):
        at = self.idle(29)
        database = self.tokens.db
        postgres = os.environ.get("TEST_POSTGRES_DSN")
        (session_migration.migrate_postgres if postgres else session_migration.migrate_sqlite)(database)
        self.assertEqual(self.token().last_activity_at, at)


if __name__ == "__main__":
    unittest.main()
