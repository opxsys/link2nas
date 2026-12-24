#!/usr/bin/env python3
"""
Unit tests: a session ends after the configured time without user activity.

Run from project root:
    python3 scripts/tests/unit/test_session_inactivity.py
"""

import json
import os
import sys
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jobs_api_fixtures import JobsApiTestCase

from backend.models.app_setting import AppSetting
from backend.routes_v2._context import ApiAuthError
from backend.routes_v2.admin_app_settings import admin_app_settings_bp
from backend.routes_v2.auth import auth_v2_bp
from backend.services_v2.app_settings_service import (
    SECURITY_TOKEN_TTL_KEY, AppSettingsService, AppSettingsValidationError,
)
from backend.storage import session_migration

WEB = {"X-Link2NAS-Client": "web"}


class SessionInactivityTests(JobsApiTestCase):
    def setUp(self):
        super().setUp()
        # As app.py does.
        self.app.register_blueprint(auth_v2_bp)
        self.app.register_error_handler(ApiAuthError, lambda error: ({"error": error.message}, 401))
        self.nonce, self.account_user, self.headers = self.make_account()
        self.tokens = self.repos.api_token_repository
        self.settings_service = AppSettingsService(self.repos.app_settings_repository)
        self.app.config["APP_SETTINGS_SERVICE_V2"] = self.settings_service

    def token(self, nonce=None):
        return self.tokens.list_for_user(f"{nonce or self.nonce}-user")[0]

    def idle(self, minutes, nonce=None):
        at = (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat()
        self.tokens.touch(f"{nonce or self.nonce}-token-id", at)
        return at

    def set_delay(self, minutes):
        return self.settings_service.save_security_token_ttl({"session_inactivity_minutes": minutes})

    def configure(self, minutes):
        """A delay that has always been in force: nothing expired under another one."""
        self.repos.app_settings_repository.upsert(AppSetting(
            key=SECURITY_TOKEN_TTL_KEY, updated_at="2026-01-01T00:00:00+00:00",
            value_json=json.dumps({"session_inactivity_minutes": minutes})))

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

    def test_a_shorter_delay_applies_at_once(self):
        self.idle(20)
        self.assertEqual(self.get(WEB).status_code, 200)
        self.set_delay(10)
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

    def test_accepted_delays(self):
        self.assertEqual(self.settings_service.get_session_inactivity_minutes(), 30)
        for minutes in (0, 5, 30, 1440):
            self.assertEqual(self.set_delay(minutes)["session_inactivity_minutes"], minutes)
            self.assertEqual(self.settings_service.get_session_inactivity_minutes(), minutes)
        for refused in (-1, 1, 4, 1441, 0.5, 4.9, False, None, ""):
            with self.subTest(refused=refused), self.assertRaises(AppSettingsValidationError):
                self.set_delay(refused)

    def test_the_stored_cutoff_is_not_part_of_the_settings_response(self):
        self.set_delay(10)
        self.assertNotIn("session_revoked_before", self.settings_service.get_security_token_ttl())

    def test_the_configured_delay_is_the_one_applied(self):
        for minutes, inside, outside in ((5, 4.8, 5.5), (6, 5.5, 6.5), (30, 29, 31), (1440, 1439, 1441)):
            with self.subTest(minutes=minutes):
                nonce, _, headers = self.make_account()
                self.configure(minutes)
                self.idle(inside, nonce)
                self.assertEqual(self.get(WEB, headers).status_code, 200)
                self.idle(outside, nonce)
                self.assertEqual(self.get(WEB, headers).status_code, 401)

    def test_zero_disables_the_expiry(self):
        self.configure(0)
        self.idle(60 * 24 * 90)
        self.assertEqual(self.get(WEB).status_code, 200)
        self.assertEqual(self.report().status_code, 204)

    def test_neither_a_longer_delay_nor_zero_revives_an_expired_session(self):
        for later in ([60], [1440], [0], [0, 1440], [5, 1440]):
            with self.subTest(later=later):
                self.configure(30)
                nonce, _, headers = self.make_account()
                self.idle(40, nonce)  # expired, and no request has seen it yet
                for minutes in later:
                    self.set_delay(minutes)
                self.assertEqual(self.get(headers=headers).status_code, 401)
                self.assertFalse(self.token(nonce).is_active)

    def test_a_session_still_valid_gets_the_longer_delay(self):
        self.idle(20)
        self.set_delay(60)
        self.assertEqual(self.get(WEB).status_code, 200)

    def test_saving_the_setting_closes_the_expired_sessions_at_once(self):
        admin, admin_user, admin_headers = self.make_account()
        admin_user.role = "super_admin"
        self.users.update(admin_user)
        self.app.register_blueprint(admin_app_settings_bp)
        self.idle(40)
        response = self.client.put("/api/v2/admin/app-settings/security", headers={**admin_headers, **WEB},
                                   json={"token_ttl": {"session_inactivity_minutes": 0}})
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertFalse(self.token().is_active)
        self.assertTrue(self.token(admin).is_active)

    def test_requests_during_a_change_never_get_an_expired_session_in(self):
        for later in (0, 1440):
            with self.subTest(later=later):
                self.configure(30)
                nonce, _, headers = self.make_account()
                self.idle(40, nonce)
                change = threading.Thread(target=self.set_delay, args=(later,))
                with ThreadPoolExecutor(8) as pool:
                    calls = [pool.submit(lambda: self.app.test_client().get("/api/v2/jobs", headers=headers))
                             for _ in range(8)]
                    change.start()
                    calls += [pool.submit(lambda: self.app.test_client().get("/api/v2/jobs", headers=headers))
                              for _ in range(8)]
                change.join()
                self.assertEqual({call.result().status_code for call in calls}, {401})

    def test_concurrent_changes_keep_what_each_one_expired(self):
        self.set_delay(30)
        self.idle(40)
        changes = [threading.Thread(target=self.set_delay, args=(minutes,)) for minutes in (60, 1440, 0, 90) * 3]
        for change in changes:
            change.start()
        for change in changes:
            change.join()
        self.assertEqual(self.get().status_code, 401)


if __name__ == "__main__":
    unittest.main()
