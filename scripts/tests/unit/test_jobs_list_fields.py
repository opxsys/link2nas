#!/usr/bin/env python3
"""
Unit tests: the derived list columns follow every write, and their migration.

Run from project root:
    python3 scripts/tests/unit/test_jobs_list_fields.py
"""

import json
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from destination_permission_fixtures import PermissionTestCase, magnet

from backend.repositories import job_list_mixin
from backend.services_v2.job_support.list_fields import derive_list_fields
from backend.storage import job_list_migration


def derive(source_type="magnet", source_value="magnet:?xt=urn:btih:abc", payload=None, links=None):
    return derive_list_fields(
        job_id="ID", source_type=source_type, source_value=source_value,
        provider_payload_json=payload if isinstance(payload, str) or payload is None else json.dumps(payload),
        output_links_json=links if isinstance(links, str) or links is None else json.dumps(links))


class DerivationTests(unittest.TestCase):
    def test_names_like_the_interface(self):
        for kwargs, name in (
            ({"payload": {"filename": "F", "name": "N"}}, "F"),
            ({"payload": {"name": "N"}}, "N"),
            ({"links": [{"filename": "L"}]}, "L"),
            ({"source_value": "magnet:?xt=urn:btih:a&dn=Le+Film%20%C3%A9t%C3%A9&tr=x"}, "Le Film été"),
            ({"source_value": "magnet:?xt=urn:btih:a&dn=bad%zz"}, "ID"),
            ({"source_value": "magnet:?xt=urn:btih:a&dn=bad%ff"}, "ID"),
            ({"source_value": "magnet:?xt=urn:btih:a"}, "ID"),
            ({"source_type": "torrent_file", "source_value": "torrent:HASH"}, "ID"),
            ({"source_type": "direct_link", "source_value": "https://u:p@h.invalid:8/d/TOKEN?k=1#f"},
             "h.invalid:8/…"),
            ({"source_type": "direct_link", "source_value": "h.invalid/d/TOKEN"}, "h.invalid/…"),
            ({"source_type": "direct_link", "source_value": "plain TOKEN text"}, "ID"),
            ({"source_type": "direct_link", "source_value": "https://[bad/TOKEN"}, "ID"),
            ({"source_type": "direct_link", "source_value": "https://h.invalid:x/TOKEN"}, "ID"),
            ({"source_type": "direct_link", "source_value": ""}, "ID"),
            ({"payload": {"filename": "https://h.invalid/d/TOKEN"}}, "h.invalid/…"),
        ):
            with self.subTest(kwargs=kwargs):
                self.assertEqual(derive(**kwargs).display_name, name)

    def test_sizes_and_file_counts(self):
        for kwargs, size, count in (
            ({}, None, 0),
            ({"payload": {"bytes": 0, "filesize": 7}}, 7, 0),
            ({"payload": {"size": "12"}}, 12, 0),
            ({"payload": {"bytes": "much"}}, None, 0),
            ({"payload": {"bytes": 1e999}}, None, 0),
            ({"payload": {"bytes": 2**70}}, None, 0),
            ({"payload": {"files": [{}, "no", {}]}}, None, 2),
            ({"payload": {"files": ["no"]}, "links": [{}]}, None, 0),
            ({"payload": {"files": []}, "links": [{"filesize": 3}, "no"]}, 3, 1),
            ({"payload": "{broken", "links": "{broken"}, None, 0),
        ):
            with self.subTest(kwargs=kwargs):
                fields = derive(**kwargs)
                self.assertEqual((fields.total_size, fields.files_count), (size, count))

    def test_hostile_text_stays_storable(self):
        fields = derive(payload='{"filename": "a\\u0000b\\ud800' + "é" * 2000 + '"}')
        self.assertNotIn("\x00", fields.display_name)
        fields.display_name.encode("utf-8")
        self.assertEqual((len(fields.display_name), len(fields.search_name)), (500, 500))
        self.assertEqual(derive(payload="[" * 100000).display_name, "ID")


class ColumnCase(PermissionTestCase):
    def stored(self):
        with self.jobs.db.connect() as conn:
            return [dict(r) for r in conn.execute(
                f"SELECT * FROM jobs WHERE user_id = {self.jobs.placeholder} ORDER BY id",
                (self.user.id,)).fetchall()]

    def assert_consistent(self):
        rows = self.stored()
        for row in rows:
            expected = derive_list_fields(
                job_id=row["id"], source_type=row["source_type"], source_value=row["source_value"],
                provider_payload_json=row["provider_payload_json"], output_links_json=row["output_links_json"])
            self.assertEqual(tuple(row[c] for c in expected._fields), tuple(expected), row["id"])
            self.assertEqual(row["derived_version"], job_list_mixin.DERIVED_VERSION)
        return rows

    def one(self, job_id):
        return next(r for r in self.stored() if r["id"] == job_id)

    def sql(self, statement, params=()):
        with self.jobs.db.connect() as conn:
            conn.execute(statement.replace("?", self.jobs.placeholder), params)

    def migrate(self):
        migrate = (job_list_migration.migrate_postgres if self.jobs.placeholder == "%s"
                   else job_list_migration.migrate_sqlite)
        return migrate(self.jobs.db)


class WritePathTests(ColumnCase):
    def test_every_repository_write_of_a_source(self):
        job_id = self.seed("downloading")
        self.assert_consistent()
        for number, method in enumerate(("update_provider_state", "update_refresh_state",
                                         "update_after_select_files", "update_full_reset"), start=1):
            with self.subTest(method=method):
                job = self.job(job_id)
                job.provider_payload_json = json.dumps({"filename": method, "bytes": number})
                getattr(self.jobs, method)(job)
                self.assert_consistent()
                self.assertEqual(self.one(job_id)["display_name"], method)
        job = self.job(job_id)
        job.provider_payload_json = None
        self.jobs.update_full_reset(job)
        job.output_links_json = json.dumps([{"filename": "linked", "filesize": 9}])
        self.jobs.update_unrestrict_state(job)
        self.assert_consistent()
        self.assertEqual(self.one(job_id)["display_name"], "linked")

    def test_status_and_destination_writes_leave_them_right(self):
        job_id = self.seed("downloading")
        job = self.job(job_id)
        job.status, job.destination_progress, job.error_message = "failed", 40, "x"
        self.jobs.update_status_state(job)
        self.jobs.update_destination_state(job)
        self.jobs.record_provider_failure(job, "fingerprint", terminal=True)
        self.assert_consistent()

    def test_create_clone_delete_and_cleanup(self):
        ready = self.seed("ready")
        clone = self.post(f"/api/v2/jobs/{ready}/clone-with-provider",
                          json={"provider_config_id": self.other_provider_id})
        self.assertEqual(clone.status_code, 201, clone.get_data(as_text=True))
        self.assertEqual(self.post("/api/v2/jobs", json={"source_type": "magnet",
                                                        "source_value": magnet()}).status_code, 201)
        self.post("/api/v2/jobs/bulk", json={"source_value": magnet() + "\n" + magnet()})
        self.post("/api/v2/jobs/torrent-file", data={"file": self.torrent()})
        self.assertEqual(len(self.assert_consistent()), 6)
        self.assertEqual(self.client.delete(f"/api/v2/jobs/{ready}", headers=self.headers).status_code, 204)
        self.jobs.cleanup_by_status_before("created", "2999-01-01")
        self.assert_consistent()

    def test_refresh_scheduler_and_download_worker(self):
        job_id = self.seed("downloading")
        info = {"status": "downloading", "filename": "from the provider", "bytes": 123, "links": [],
                "files": [{"id": 1}, {"id": 2}]}
        with patch("destination_permission_fixtures.FakeProvider.get_torrent_info", lambda _s, _i: info):
            self.assertEqual(self.post(f"/api/v2/jobs/{job_id}/refresh").status_code, 200)
        row = self.assert_consistent()[0]
        self.assertEqual((row["display_name"], row["total_size"], row["files_count"]),
                         ("from the provider", 123, 2))
        self.run_scheduler()
        self.assert_consistent()
        ready = self.seed("ready")
        self.post(f"/api/v2/jobs/{ready}/send-to-destination", json={})
        self.run_worker(ready)
        self.assertEqual(self.job(ready).destination_status, "sent")
        self.assert_consistent()

    def test_a_write_without_the_new_columns_marks_the_row_stale(self):
        job_id = self.seed()
        # What the previous release does: it knows nothing about the columns.
        self.sql("UPDATE jobs SET status = 'failed' WHERE id = ?", (job_id,))
        self.assertIsNotNone(self.one(job_id)["derived_version"])
        payload = json.dumps({"filename": "written by beta.9"})
        self.sql("UPDATE jobs SET provider_payload_json = ? WHERE id = ?", (payload, job_id))
        self.assertIsNone(self.one(job_id)["derived_version"])
        self.assertEqual(self.migrate(), 1)
        self.assertEqual(self.assert_consistent()[0]["display_name"], "written by beta.9")


class MigrationTests(ColumnCase):
    def test_interrupted_fill_resumes(self):
        for _ in range(7):
            self.seed()
        self.sql("UPDATE jobs SET derived_version = NULL, display_name = NULL, search_name = NULL")
        calls = []

        def failing(conn, placeholder, row):
            if len(calls) == 4:
                raise KeyboardInterrupt
            calls.append(row["id"])
            job_list_mixin.write_list_fields(conn, placeholder, row)

        with patch.object(job_list_migration, "BATCH", 3), \
             patch.object(job_list_migration, "write_list_fields", failing), \
             self.assertRaises(KeyboardInterrupt):
            self.migrate()
        # The first batch is kept, the interrupted one is rolled back whole.
        mine = self.stored()
        self.assertEqual(sum(r["derived_version"] is None for r in mine), 7 - 3)
        self.assertEqual(self.migrate(), 4)
        self.assert_consistent()
        self.assertEqual(self.migrate(), 0)


if __name__ == "__main__":
    unittest.main()
