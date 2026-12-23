#!/usr/bin/env python3
"""
Unit tests: GET /api/v2/jobs/page — search, filters, facets, sorting, pages,
parameters, isolation between users and the content of the response.

Run from project root:
    python3 scripts/tests/unit/test_jobs_page.py
"""

import json
import os
import sys
import unicodedata
import unittest
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jobs_api_fixtures import JobsApiTestCase

NAMES = ["Été à Paris", "ete a paris", "ÉTÉ 2024", "Straße.mkv", "100% Wolf", "100 Wolves", "a_b", "axb",
         "O'Brien \\ \"quoted\"", "ファイル 映画", "x' OR '1'='1", unicodedata.normalize("NFD", "Noël")]


class PageCase(JobsApiTestCase):
    def account(self):
        self.nonce, self.account_user, self.account_headers = self.make_account()
        return self.nonce

    def named(self, number, name, **values):
        payload = {"filename": name, **values.pop("payload", {})}
        return self.add_job(self.nonce, number, provider_payload_json=json.dumps(payload), **values)

    def page(self, headers=None, expect=200, **params):
        response = self.client.get("/api/v2/jobs/page?" + urlencode(params),
                                   headers=headers or self.account_headers)
        self.assertEqual(response.status_code, expect, response.get_data(as_text=True))
        return response.get_json()

    def names(self, **params):
        return [item["name"] for item in self.page(**params)["items"]]


class SearchTests(PageCase):
    def setUp(self):
        super().setUp()
        self.account()
        for number, name in enumerate(NAMES, start=1):
            self.named(number, name)

    def found(self, term):
        return sorted(unicodedata.normalize("NFC", n) for n in self.names(q=term))

    def test_case_unicode_and_accents(self):
        self.assertEqual(self.found("été"), ["ÉTÉ 2024", "Été à Paris"])
        self.assertEqual(self.found("ETE"), ["ete a paris"])
        self.assertEqual(self.found("STRASSE"), ["Straße.mkv"])
        self.assertEqual(self.found("映画"), ["ファイル 映画"])
        self.assertEqual(self.found("noël"), ["Noël"])
        self.assertEqual(self.found(unicodedata.normalize("NFD", "NOËL")), ["Noël"])

    def test_wildcards_and_quotes_are_literal(self):
        self.assertEqual(self.found("%"), ["100% Wolf"])
        self.assertEqual(self.found("100%"), ["100% Wolf"])
        self.assertEqual(self.found("_"), ["a_b"])
        self.assertEqual(self.found("\\"), ["O'Brien \\ \"quoted\""])
        self.assertEqual(self.found("' OR '"), ["x' OR '1'='1"])
        self.assertEqual(self.found("; DROP TABLE jobs; --"), [])
        self.assertEqual(self.page()["total"], len(NAMES))

    def test_outer_spaces_are_ignored(self):
        self.assertEqual(self.found("  wolf  "), ["100% Wolf"])
        self.assertEqual(self.page(q="   ")["total"], len(NAMES))


class FilterSortPageTests(PageCase):
    def setUp(self):
        super().setUp()
        self.account()
        for number in range(1, 61):
            size = None if number % 10 == 0 else number * 100
            self.named(
                number, f"job {number:02d}", payload={"bytes": size},
                status=("completed", "failed", " Failed ")[number % 3],
                provider_profile_name="alpha" if number % 2 else "beta",
                destination_profile_name="nas" if number % 4 == 0 else None,
                destination_name="synology" if number % 4 == 0 else None)

    def every_item(self, **params):
        first = self.page(per_page=25, **params)
        items = list(first["items"])
        for number in range(2, first["pages"] + 1):
            items += self.page(per_page=25, page=number, **params)["items"]
        self.assertEqual(len(items), first["total"])
        self.assertEqual(len({i["id"] for i in items}), first["total"], "pages overlap")
        return items

    def test_defaults(self):
        body = self.page()
        self.assertEqual((body["page"], body["per_page"], body["total"], body["pages"]), (1, 50, 60, 2))
        self.assertEqual(len(body["items"]), 50)
        dates = [i["created_at"] for i in body["items"]]
        self.assertEqual(dates, sorted(dates, reverse=True))

    def test_combined_filters(self):
        items = self.every_item(status="failed", provider="alpha", destination="links-only", q="job 1")
        expected = {f"job {n:02d}" for n in range(10, 20) if n % 3 and n % 2 and n % 4}
        self.assertEqual({i["name"] for i in items}, expected)

    def test_facets_cover_every_match_and_ignore_their_own_filter(self):
        body = self.page(per_page=25, status="FAILED", provider="alpha")
        facets = {name: {f["value"]: f["count"] for f in values} for name, values in body["facets"].items()}
        alpha = [n for n in range(1, 61) if n % 2]
        failed = [n for n in range(1, 61) if n % 3]
        self.assertEqual(body["total"], len([n for n in alpha if n % 3]))
        self.assertEqual(facets["statuses"], {"completed": len([n for n in alpha if not n % 3]),
                                              "failed": len([n for n in alpha if n % 3])})
        self.assertEqual(facets["providers"], {"alpha": len([n for n in failed if n % 2]),
                                               "beta": len([n for n in failed if not n % 2])})
        self.assertEqual(facets["destinations"], {"links-only": body["total"]})

    def test_every_sort_is_complete_and_ordered(self):
        for sort, key in (("created_at", "created_at"), ("updated_at", "updated_at"), ("name", "name"),
                          ("size", "filesize"), ("status", "status")):
            for order in ("asc", "desc"):
                with self.subTest(sort=sort, order=order):
                    items = self.every_item(sort=sort, order=order)
                    values = [i[key] for i in items]
                    known = [v for v in values if v is not None]
                    self.assertEqual(values[:len(known)], known, "unknown sizes come last")
                    if sort != "status":  # PostgreSQL collates punctuation its own way
                        self.assertEqual(known, sorted(known, reverse=order == "desc"))
                    # Equal values are ordered by id, in the same direction.
                    ties = [i["id"] for i in items if i[key] == items[-1][key]]
                    self.assertEqual(ties, sorted(ties, reverse=order == "desc"))

    def test_beyond_the_last_page_and_empty_results(self):
        body = self.page(page=1000)
        self.assertEqual((body["items"], body["total"], body["pages"]), ([], 60, 2))
        body = self.page(q="nothing matches this")
        self.assertEqual((body["items"], body["total"], body["pages"]), ([], 0, 0))
        for name in ("status", "provider", "destination"):
            self.assertEqual(self.page(**{name: "' OR 1=1 --"})["total"], 0, name)

    def test_invalid_parameters_are_refused(self):
        for params in ({"page": 0}, {"page": -1}, {"page": "1.5"}, {"page": "x"}, {"page": "9" * 40},
                       {"page": "²"}, {"per_page": 0}, {"per_page": 51}, {"per_page": 10000},
                       {"sort": "id; DROP TABLE jobs"}, {"sort": "user_id"}, {"order": "sideways"},
                       {"q": "x" * 501}, {"q": "a\x00b"}, {"provider": "\x00"}):
            with self.subTest(params=params):
                self.assertIn("error", self.page(expect=400, **params))
        for size in (25, 50, 100, 200):
            self.assertEqual(self.page(per_page=size)["per_page"], size)


class ContentAndSecurityTests(PageCase):
    def test_light_item_without_source_payload_or_links(self):
        nonce = self.account()
        self.seed_catalogue(nonce)
        self.add_job(nonce, 40, source_type="direct_link",
                     source_value="https://user:pw@files.example.invalid/dl/PATHTOKEN/film.mkv?token=SECRET#frag")
        self.add_job(nonce, 41, source_value="magnet:?xt=urn:btih:" + "f" * 40, status="failed")
        body = self.page(per_page=100)
        text = json.dumps(body)
        for forbidden in ("PATHTOKEN", "magnet:", "xt=urn", "SECRET", "user:pw", "example.invalid/a", "example.invalid/da",
                          "/volume1", "userdata", "payload", "output_links", "source_value", "download_url"):
            self.assertNotIn(forbidden, text)
        self.assertIn("files.example.invalid/…", [i["name"] for i in body["items"]])
        self.assertEqual(self.page(q="PATHTOKEN")["total"], 0)
        self.assertEqual(sorted(body["items"][0]), [
            "created_at", "destination_name", "destination_profile_name", "destination_progress",
            "destination_status", "files_count", "filesize", "id", "name", "progress", "provider_name",
            "provider_profile_name", "source_type", "status", "updated_at"])

    def test_jobs_without_name_size_or_file(self):
        nonce = self.account()
        job_id = self.add_job(nonce, 1, source_value="magnet:?xt=urn:btih:" + "a" * 40,
                              provider_name=None, provider_profile_name=None, provider_config_id=None)
        item = self.page()["items"][0]
        self.assertEqual((item["name"], item["filesize"], item["files_count"]), (job_id, None, 0))
        self.assertEqual(self.page()["facets"]["providers"], [])

    def test_items_agree_with_the_detail_endpoint(self):
        nonce = self.account()
        self.seed_catalogue(nonce)
        for item in self.page()["items"]:
            detail = self.client.get(f"/api/v2/jobs/{item['id']}", headers=self.account_headers).get_json()
            with self.subTest(item=item["id"]):
                self.assertEqual(item["files_count"], len(detail["files"]))
                self.assertEqual(item["filesize"], detail["filesize"])
                self.assertEqual(item["progress"], detail["progress"])
                if detail["filename"]:
                    self.assertEqual(item["name"], detail["filename"])

    def test_nothing_of_another_user_is_listed_counted_or_searched(self):
        first = self.account()
        headers = self.account_headers
        self.named(1, "shared word FIRST", provider_profile_name="first only")
        self.account()
        self.named(1, "shared word SECOND", provider_profile_name="second only")
        self.named(2, "shared word SECOND bis", provider_profile_name="second only")
        body = self.page(headers=headers, q="shared word")
        self.assertEqual((body["total"], [i["name"] for i in body["items"]]), (1, ["shared word FIRST"]))
        self.assertEqual(body["facets"]["providers"], [{"value": "first only", "count": 1}])
        self.assertEqual(self.page(headers=headers, provider="second only")["total"], 0)
        self.assertNotIn("second", json.dumps(body).lower().replace(first, ""))
        other = self.page()["items"][0]["id"]
        self.assertEqual(self.client.get(f"/api/v2/jobs/{other}", headers=headers).status_code, 404)

    def test_disabled_expired_and_anonymous_are_refused(self):
        self.account()
        self.named(1, "x")
        self.assertEqual(self.client.get("/api/v2/jobs/page").status_code, 401)
        for change in ({"is_active": False},
                       {"is_active": True, "account_expires_at": "2020-01-01T00:00:00+00:00"}):
            for name, value in change.items():
                setattr(self.account_user, name, value)
            self.users.update(self.account_user)
            self.page(expect=401)


if __name__ == "__main__":
    unittest.main()
