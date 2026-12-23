#!/usr/bin/env python3
"""Focused, network-free regression tests for Prowlarr -> AllDebrid uploads."""

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from backend.routes_v2.jobs import jobs_v2_bp
from backend.services_v2.providers.alldebrid_client import (
    AllDebridApiError,
    AllDebridClient,
    AllDebridClientError,
)
from backend.services_v2.providers.alldebrid_provider import AllDebridProvider
from scripts.tests.unit.test_prowlarr_bloc4_create_job import (
    _DOWNLOAD_URL,
    _MAGNET,
    _USER_TOKEN,
    _VALID_TORRENT,
    FakeJob,
    FakeJobService,
    _make_app,
    _make_cache_with_result,
    _mock_http_ok,
    _mock_http_redirect,
    _post_jobs,
)


class _FakeResponse:
    def __init__(self, payload, *, status_code=200, content_type="application/json", text=""):
        self._payload = payload
        self.status_code = status_code
        self.headers = {"Content-Type": content_type} if content_type else {}
        self.text = text

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


class _RecordingSession:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []
        self.prepared_headers = None
        self.prepared_body = None

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if kwargs.get("files"):
            prepared = requests.Request(
                "POST",
                url,
                headers=kwargs.get("headers"),
                files=kwargs["files"],
            ).prepare()
            self.prepared_headers = dict(prepared.headers)
            self.prepared_body = prepared.body
        return self.responses.pop(0)

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.responses.pop(0)


def _success_magnet_response():
    return _FakeResponse({
        "status": "success",
        "data": {
            "magnets": [{
                "id": 123456,
                "hash": "abc123",
                "name": "Example magnet",
                "ready": True,
                "size": 42,
            }],
        },
    })


def _success_file_response():
    return _FakeResponse({
        "status": "success",
        "data": {
            "files": [{
                "file": "example.torrent",
                "id": 654321,
                "hash": "def456",
                "name": "Example torrent",
                "ready": False,
                "size": 84,
            }],
        },
    })


class _AllDebridBackedJobService(FakeJobService):
    """Small route harness that really executes the AllDebrid provider adapter."""

    def __init__(self, provider: AllDebridProvider, work_dir: str):
        super().__init__()
        self.provider = provider
        self.work_dir = Path(work_dir)
        self.source_type = None
        self.source_value = None
        self.torrent_bytes = None

    def create_job(self, context, source_type, source_value, **kwargs):
        job = super().create_job(context, source_type, source_value, **kwargs)
        job.provider_name = "alldebrid"
        self.source_type = source_type
        self.source_value = source_value
        return job

    def create_torrent_file_job(self, context, uploaded_path, **kwargs):
        self.torrent_bytes = Path(uploaded_path).read_bytes()
        job, reused = super().create_torrent_file_job(context, uploaded_path, **kwargs)
        job.provider_name = "alldebrid"
        self.source_type = "torrent_file"
        return job, reused

    def start_job(self, context, job_id):
        self.last_start_job_id = job_id
        if self.source_type == "magnet":
            result = self.provider.add_magnet(self.source_value)
        else:
            cached_path = self.work_dir / "cached.torrent"
            cached_path.write_bytes(self.torrent_bytes)
            result = self.provider.add_torrent_file(str(cached_path))

        job = FakeJob(source_type=self.source_type or "torrent_file")
        job.id = job_id
        job.status = "started"
        job.provider_name = "alldebrid"
        job.provider_resource_id = str(result["id"])
        job.provider_payload_json = json.dumps(result)
        return job


class TestAllDebridOfficialContract(unittest.TestCase):
    def test_magnet_endpoint_auth_payload_and_documented_fields(self):
        session = _RecordingSession(_success_magnet_response())
        provider = AllDebridProvider(AllDebridClient("https://api.alldebrid.com", "secret", session=session))

        result = provider.add_magnet(_MAGNET)

        url, kwargs = session.calls[0]
        self.assertEqual(url, "https://api.alldebrid.com/v4/magnet/upload")
        self.assertEqual(kwargs["data"], {"magnets[]": _MAGNET})
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer secret")
        self.assertIsNone(kwargs["files"])
        self.assertEqual(result, {
            "id": 123456,
            "hash": "abc123",
            "name": "Example magnet",
            "ready": True,
            "size": 42,
        })

    def test_direct_torrent_upload_builds_documented_multipart(self):
        session = _RecordingSession(_success_file_response())
        provider = AllDebridProvider(AllDebridClient("https://api.alldebrid.com", "secret", session=session))
        with tempfile.TemporaryDirectory() as work_dir:
            path = Path(work_dir) / "direct-upload.torrent"
            path.write_bytes(_VALID_TORRENT)

            result = provider.add_torrent_file(str(path))

        url, kwargs = session.calls[0]
        self.assertEqual(url, "https://api.alldebrid.com/v4/magnet/upload/file")
        self.assertEqual(set(kwargs["files"]), {"files[]"})
        filename, _stream, part_type = kwargs["files"]["files[]"]
        self.assertEqual(filename, "direct-upload.torrent")
        self.assertEqual(part_type, "application/x-bittorrent")
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer secret")
        self.assertIn("multipart/form-data; boundary=", session.prepared_headers["Content-Type"])
        self.assertIn(b'name="files[]"', session.prepared_body)
        self.assertIn(b'filename="direct-upload.torrent"', session.prepared_body)
        self.assertIn(b"Content-Type: application/x-bittorrent", session.prepared_body)
        self.assertIn(_VALID_TORRENT, session.prepared_body)
        self.assertEqual(result, {
            "id": 654321,
            "hash": "def456",
            "name": "Example torrent",
            "ready": False,
            "size": 84,
        })

    def test_global_success_with_torrent_item_error_is_rejected(self):
        response = _FakeResponse({
            "status": "success",
            "data": {"files": [{"error": {
                "code": "MAGNET_INVALID_FILE",
                "message": "File is not a valid torrent",
            }}]},
        })
        provider = AllDebridProvider(AllDebridClient(
            "https://api.alldebrid.com", "secret", session=_RecordingSession(response)
        ))
        with tempfile.TemporaryDirectory() as work_dir:
            path = Path(work_dir) / "bad.torrent"
            path.write_bytes(_VALID_TORRENT)
            with self.assertRaisesRegex(AllDebridApiError, "MAGNET_INVALID_FILE"):
                provider.add_torrent_file(str(path))

    def test_global_success_with_magnet_item_error_is_rejected(self):
        response = _FakeResponse({
            "status": "success",
            "data": {"magnets": [{"error": {
                "code": "MAGNET_INVALID_URI",
                "message": "Magnet is not valid",
            }}]},
        })
        provider = AllDebridProvider(AllDebridClient(
            "https://api.alldebrid.com", "secret", session=_RecordingSession(response)
        ))
        with self.assertRaisesRegex(AllDebridApiError, "MAGNET_INVALID_URI"):
            provider.add_magnet(_MAGNET)

    def test_alldebrid_error_json_is_rejected(self):
        response = _FakeResponse(
            {"status": "error", "error": {"code": "MAGNET_FILE_UPLOAD_FAILED", "message": "Upload failed"}},
            status_code=400,
        )
        client = AllDebridClient("https://api.alldebrid.com", "secret", session=_RecordingSession(response))
        with tempfile.TemporaryDirectory() as work_dir:
            path = Path(work_dir) / "upload.torrent"
            path.write_bytes(_VALID_TORRENT)
            with self.assertRaisesRegex(AllDebridApiError, "MAGNET_FILE_UPLOAD_FAILED"):
                client.add_torrent_file(str(path))

    def test_unexpected_alldebrid_response_is_rejected(self):
        response = _FakeResponse({"status": "success", "data": {"files": {"id": 1}}})
        provider = AllDebridProvider(AllDebridClient(
            "https://api.alldebrid.com", "secret", session=_RecordingSession(response)
        ))
        with tempfile.TemporaryDirectory() as work_dir:
            path = Path(work_dir) / "upload.torrent"
            path.write_bytes(_VALID_TORRENT)
            with self.assertRaisesRegex(AllDebridApiError, "Unexpected"):
                provider.add_torrent_file(str(path))

    def test_missing_global_status_is_rejected(self):
        response = _FakeResponse({"data": {"magnets": [{"id": 1}]}})
        client = AllDebridClient(
            "https://api.alldebrid.com",
            "secret",
            session=_RecordingSession(response),
        )
        with self.assertRaisesRegex(AllDebridApiError, "status=missing"):
            client.add_magnet(_MAGNET)

    def test_item_error_redacts_urls_and_secret_values(self):
        response = _FakeResponse({
            "status": "success",
            "data": {"magnets": [{"error": {
                "code": "MAGNET_INVALID_URI",
                "message": "Rejected token=TOPSECRET https://example.test/?apikey=HIDDEN",
            }}]},
        })
        provider = AllDebridProvider(AllDebridClient(
            "https://api.alldebrid.com", "secret", session=_RecordingSession(response)
        ))
        with self.assertRaises(AllDebridApiError) as raised:
            provider.add_magnet(_MAGNET)
        rendered = str(raised.exception)
        self.assertNotIn("TOPSECRET", rendered)
        self.assertNotIn("HIDDEN", rendered)
        self.assertNotIn("https://", rendered)

    def test_empty_torrent_is_not_sent(self):
        session = _RecordingSession(_success_file_response())
        client = AllDebridClient("https://api.alldebrid.com", "secret", session=session)
        with tempfile.TemporaryDirectory() as work_dir:
            path = Path(work_dir) / "empty.torrent"
            path.write_bytes(b"")
            with self.assertRaisesRegex(AllDebridClientError, "empty"):
                client.add_torrent_file(str(path))
        self.assertEqual(session.calls, [])


class TestProwlarrToAllDebridIntegration(unittest.TestCase):
    def test_prowlarr_magnet_reaches_alldebrid_magnet_endpoint(self):
        session = _RecordingSession(_success_magnet_response())
        provider = AllDebridProvider(AllDebridClient("https://api.alldebrid.com", "secret", session=session))
        cache, result_id = _make_cache_with_result(magnet_url=_MAGNET, download_url=None)
        with tempfile.TemporaryDirectory() as work_dir:
            service = _AllDebridBackedJobService(provider, work_dir)
            app = _make_app(cache=cache, job_service=service)
            with app.test_client() as client:
                response = _post_jobs(client, {"result_id": result_id})

        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.get_json()["started"])
        self.assertEqual(session.calls[0][0], "https://api.alldebrid.com/v4/magnet/upload")
        self.assertEqual(session.calls[0][1]["data"], {"magnets[]": _MAGNET})

    def test_prowlarr_magnet_redirect_reaches_alldebrid_magnet_endpoint(self):
        session = _RecordingSession(_success_magnet_response())
        provider = AllDebridProvider(AllDebridClient("https://api.alldebrid.com", "secret", session=session))
        cache, result_id = _make_cache_with_result(magnet_url=None, download_url=_DOWNLOAD_URL)
        prowlarr_get = MagicMock(return_value=_mock_http_redirect(301, _MAGNET))
        with tempfile.TemporaryDirectory() as work_dir:
            service = _AllDebridBackedJobService(provider, work_dir)
            app = _make_app(cache=cache, job_service=service)
            with app.test_client() as client, patch(
                "backend.routes_v2.prowlarr_search.requests.get", prowlarr_get
            ):
                response = _post_jobs(client, {"result_id": result_id})

        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.get_json()["started"])
        self.assertEqual(response.get_json()["source_type"], "magnet")
        self.assertEqual(prowlarr_get.call_count, 1)
        self.assertEqual(session.calls[0][0], "https://api.alldebrid.com/v4/magnet/upload")
        self.assertEqual(session.calls[0][1]["data"], {"magnets[]": _MAGNET})

    def test_prowlarr_torrent_url_is_fetched_then_uploaded_to_alldebrid(self):
        session = _RecordingSession(_success_file_response())
        provider = AllDebridProvider(AllDebridClient("https://api.alldebrid.com", "secret", session=session))
        cache, result_id = _make_cache_with_result(magnet_url=None, download_url=_DOWNLOAD_URL)
        with tempfile.TemporaryDirectory() as work_dir:
            service = _AllDebridBackedJobService(provider, work_dir)
            app = _make_app(cache=cache, job_service=service)
            with app.test_client() as client, patch(
                "backend.routes_v2.prowlarr_search.requests.get",
                _mock_http_ok(_VALID_TORRENT, content_type="binary/octet-stream"),
            ):
                response = _post_jobs(client, {"result_id": result_id})

        self.assertEqual(response.status_code, 201)
        self.assertTrue(response.get_json()["started"])
        self.assertEqual(session.calls[0][0], "https://api.alldebrid.com/v4/magnet/upload/file")
        self.assertIn(_VALID_TORRENT, session.prepared_body)

    def test_existing_direct_torrent_route_still_uploads_to_alldebrid(self):
        session = _RecordingSession(_success_file_response())
        provider = AllDebridProvider(AllDebridClient("https://api.alldebrid.com", "secret", session=session))
        with tempfile.TemporaryDirectory() as work_dir:
            service = _AllDebridBackedJobService(provider, work_dir)
            app = _make_app(job_service=service)
            settings = type("Settings", (), {
                "LINK2NAS_SINGLE_USER_MODE": False,
                "TEMP_DIR": work_dir,
            })()
            app.config["SETTINGS"] = settings
            app.register_blueprint(jobs_v2_bp)
            with app.test_client() as client, patch(
                "backend.routes_v2.jobs_support.create_routes.serialize_job",
                lambda job, context: {"id": job.id, "status": job.status},
            ):
                response = client.post(
                    "/api/v2/jobs/torrent-file",
                    data={
                        "file": (io.BytesIO(_VALID_TORRENT), "manual.torrent"),
                        "auto_start": "true",
                    },
                    content_type="multipart/form-data",
                    headers={"X-Api-Key": _USER_TOKEN},
                )

        self.assertEqual(response.status_code, 201)
        self.assertIsNone(response.get_json()["error"])
        self.assertEqual(session.calls[0][0], "https://api.alldebrid.com/v4/magnet/upload/file")
        self.assertIn(_VALID_TORRENT, session.prepared_body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
