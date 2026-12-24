#!/usr/bin/env python3
"""
Unit tests: how the built interface is served (backend/web/static_ui.py).

Run from project root:
    python3 scripts/tests/unit/test_static_ui.py
"""

import gzip
import os
import sys
import tempfile
import unittest

from flask import Flask, jsonify

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))

from backend.web.static_ui import register_static_ui

PAGE = b"<!doctype html><div id=root></div>"
SCRIPT = b"console.log('link2nas')\n" * 100
IMMUTABLE = "public, max-age=31536000, immutable"


class StaticUiTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dist = os.path.join(folder.name, "dist")
        os.makedirs(os.path.join(self.dist, "assets"))
        self.write("index.html", PAGE)
        self.write("assets/app-abc123.js", SCRIPT)
        self.write("assets/app-abc123.js.gz", gzip.compress(SCRIPT))
        self.write("assets/app-abc123.js.br", b"brotli-bytes")
        self.write("assets/tiny-1.js", b"x")
        with open(os.path.join(folder.name, "secret"), "wb") as handle:
            handle.write(b"secret")
        app = Flask(__name__, static_folder=None)

        @app.get("/api/v2/things")
        def things():
            return jsonify([])

        @app.get("/api/v2/own-rule")
        def own_rule():
            return jsonify([]), 200, {"Cache-Control": "no-cache"}

        register_static_ui(app, self.dist)
        self.client = app.test_client()

    def write(self, name, content):
        with open(os.path.join(self.dist, name), "wb") as handle:
            handle.write(content)

    def get(self, path, accept="", **headers):
        response = self.client.get(path, headers={"Accept-Encoding": accept, **headers})
        self.addCleanup(response.close)
        return response

    def test_sends_the_best_encoding_the_browser_accepts(self):
        for accept, encoding, body in (
            ("gzip, deflate, br", "br", b"brotli-bytes"),
            ("gzip", "gzip", gzip.compress(SCRIPT)),
            ("br;q=0, gzip", "gzip", gzip.compress(SCRIPT)),
            ("", None, SCRIPT),
            ("deflate", None, SCRIPT),
        ):
            with self.subTest(accept=accept):
                response = self.get("/assets/app-abc123.js", accept)
                self.assertEqual(response.headers.get("Content-Encoding"), encoding)
                if encoding != "gzip":
                    self.assertEqual(response.data, body)
                else:
                    self.assertEqual(gzip.decompress(response.data), SCRIPT)
                self.assertIn("javascript", response.mimetype)
                self.assertIn("Accept-Encoding", response.headers["Vary"])
        small = self.get("/assets/tiny-1.js", "br, gzip")
        self.assertIsNone(small.headers.get("Content-Encoding"))

    def test_only_hashed_files_are_kept_for_good(self):
        self.assertEqual(self.get("/assets/app-abc123.js").headers["Cache-Control"], IMMUTABLE)
        for path in ("/", "/index.html", "/jobs", "/settings", "/next-to-nothing/deep"):
            with self.subTest(path=path):
                response = self.get(path)
                self.assertEqual((response.status_code, response.data), (200, PAGE))
                self.assertEqual(response.headers["Cache-Control"], "no-cache")

    def test_the_page_is_revalidated_by_content_not_by_date(self):
        first = self.get("/")
        tag = first.headers["ETag"]
        self.assertEqual(self.get("/jobs", **{"If-None-Match": tag}).status_code, 304)
        stamp = os.stat(os.path.join(self.dist, "index.html"))
        self.write("index.html", PAGE.replace(b"root", b"newr"))  # same size
        os.utime(os.path.join(self.dist, "index.html"), ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
        updated = self.get("/", **{"If-None-Match": tag})
        self.assertEqual(updated.status_code, 200)
        self.assertNotEqual(updated.headers["ETag"], tag)

    def test_a_file_of_an_earlier_build_is_not_answered_with_the_page(self):
        response = self.get("/assets/app-old999.js")
        self.assertEqual(response.status_code, 404)
        self.assertNotIn(b"root", response.data)
        self.assertEqual(response.headers["Cache-Control"], "private, no-store")

    def test_nothing_outside_the_build_is_served(self):
        for path in ("/../secret", "/assets/../../secret", "/%2e%2e/secret"):
            with self.subTest(path=path):
                self.assertNotIn(b"secret", self.get(path).data)

    def test_api_answers_are_not_stored_unless_they_say_otherwise(self):
        self.assertEqual(self.get("/api/v2/things").headers["Cache-Control"], "private, no-store")
        self.assertEqual(self.get("/api/v2/own-rule").headers["Cache-Control"], "no-cache")

    def test_old_next_addresses_still_redirect(self):
        for path, target in (("/next", "/"), ("/next/", "/"), ("/next/jobs", "/jobs")):
            response = self.get(path)
            self.assertEqual((response.status_code, response.headers["Location"]), (301, target))


if __name__ == "__main__":
    unittest.main()
