import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from uuid import uuid4

import requests

from flask import Blueprint, current_app, jsonify, request
from werkzeug.utils import secure_filename

from backend.routes_v2._context import get_user_context
from backend.utils.time import utc_now_iso as _utc_now
from backend.clients.prowlarr_client import ProwlarrClient, ProwlarrClientError
from backend.routes_v2.jobs_support.request_validation import _resolve_destination_ref_for_request
from backend.routes_v2.jobs_support.errors import (
    _handle_provider_exception,
    _handle_destination_exception,
    safe_provider_error_message,
    is_provider_client_error,
)
from backend.services_v2.destination_permissions import (
    DestinationPermissionError,
    DestinationPermissionUnavailableError,
)
from backend.services_v2.destination_factory import (
    DestinationConfigDisabledError,
    DestinationConfigNotFoundError,
    UnknownDestinationError,
)

logger = logging.getLogger(__name__)

prowlarr_search_bp = Blueprint(
    "prowlarr_search_v2", __name__, url_prefix="/api/v2/prowlarr"
)

_TORRENT_CONNECT_TIMEOUT = 10
_TORRENT_READ_TIMEOUT = 30
_TORRENT_MAX_BYTES = 10 * 1024 * 1024  # 10 MB
_PROWLARR_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_PROWLARR_MAX_REDIRECTS = 5


# ── Helpers ────────────────────────────────────────────────────────────────────

class _ProwlarrFetchError(Exception):
    """Raised when the server-side torrent download fails."""
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class _ProwlarrFetchResult:
    """Exactly one source resolved from a Prowlarr download URL."""

    torrent_bytes: bytes | None = None
    magnet_url: str | None = None


def _safe_url_origin(raw_url: str) -> str:
    """Return only scheme + host (+ port), never path/query/userinfo."""
    try:
        parsed = urlsplit(str(raw_url or ""))
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return "unknown"
        host = parsed.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme}://{host}{port}"
    except (TypeError, ValueError):
        return "unknown"


def _response_content_type(resp) -> str:
    return str(resp.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()


def _looks_like_html(data: bytes, content_type: str) -> bool:
    if content_type in {"text/html", "application/xhtml+xml"}:
        return True
    prefix = data[:512].lstrip().lower()
    return prefix.startswith((b"<!doctype html", b"<html", b"<head", b"<body"))


def _log_fetch_exception(diagnostic_id: str, origin: str, exc: Exception) -> None:
    """Log a traceback without allowing a requests exception to print a secret URL."""
    safe_exc = RuntimeError(f"{type(exc).__name__}: request details redacted")
    logger.error(
        "Prowlarr torrent fetch exception: diagnostic_id=%s source_type=torrent_url "
        "origin=%s exception_type=%s",
        diagnostic_id,
        origin,
        type(exc).__name__,
        exc_info=(RuntimeError, safe_exc, exc.__traceback__),
    )


def _resolve_prowlarr_download(
    download_url: str,
    *,
    diagnostic_id: str = "unknown",
) -> _ProwlarrFetchResult:
    """Resolve a Prowlarr download URL without following non-HTTP redirects."""
    initial_origin = _safe_url_origin(download_url)
    current_url = download_url
    redirect_count = 0

    while True:
        current_origin = _safe_url_origin(current_url)
        try:
            resp = requests.get(
                current_url,
                timeout=(_TORRENT_CONNECT_TIMEOUT, _TORRENT_READ_TIMEOUT),
                stream=False,
                allow_redirects=False,
            )
        except requests.Timeout as exc:
            _log_fetch_exception(diagnostic_id, current_origin, exc)
            raise _ProwlarrFetchError("PROWLARR_DOWNLOAD_TIMEOUT", "Torrent download timed out")
        except Exception as exc:
            _log_fetch_exception(diagnostic_id, current_origin, exc)
            raise _ProwlarrFetchError("PROWLARR_DOWNLOAD_FAILED", "Failed to connect to indexer")

        if resp.status_code not in _PROWLARR_REDIRECT_STATUSES:
            break

        redirect_count += 1
        if redirect_count > _PROWLARR_MAX_REDIRECTS:
            raise _ProwlarrFetchError(
                "PROWLARR_TOO_MANY_REDIRECTS",
                "Prowlarr download exceeded the redirect limit.",
            )

        location = str(resp.headers.get("Location") or "").strip()
        if not location:
            raise _ProwlarrFetchError(
                "PROWLARR_REDIRECT_INVALID",
                "Prowlarr returned a redirect without a valid destination.",
            )

        try:
            location_scheme = urlsplit(location).scheme.lower()
        except (TypeError, ValueError):
            raise _ProwlarrFetchError(
                "PROWLARR_REDIRECT_INVALID",
                "Prowlarr returned a redirect without a valid destination.",
            )

        if location_scheme == "magnet":
            if not location.startswith("magnet:?"):
                raise _ProwlarrFetchError(
                    "PROWLARR_REDIRECT_INVALID",
                    "Prowlarr returned an invalid magnet redirect.",
                )
            logger.info(
                "Prowlarr download redirect resolved: diagnostic_id=%s "
                "source_type=magnet origin=%s status=%s redirect_count=%s",
                diagnostic_id,
                initial_origin,
                resp.status_code,
                redirect_count,
            )
            return _ProwlarrFetchResult(magnet_url=location)

        try:
            next_url = urljoin(current_url, location)
            next_parsed = urlsplit(next_url)
            next_scheme = next_parsed.scheme.lower()
            next_has_host = bool(next_parsed.hostname)
        except (TypeError, ValueError):
            raise _ProwlarrFetchError(
                "PROWLARR_REDIRECT_INVALID",
                "Prowlarr returned a redirect without a valid destination.",
            )

        if next_scheme not in {"http", "https"}:
            raise _ProwlarrFetchError(
                "PROWLARR_REDIRECT_UNSUPPORTED",
                "Prowlarr returned a redirect with an unsupported URL scheme.",
            )
        if not next_has_host:
            raise _ProwlarrFetchError(
                "PROWLARR_REDIRECT_INVALID",
                "Prowlarr returned a redirect without a valid destination.",
            )

        logger.info(
            "Prowlarr download redirect followed: diagnostic_id=%s source_type=torrent_url "
            "origin=%s target_origin=%s status=%s redirect_count=%s",
            diagnostic_id,
            current_origin,
            _safe_url_origin(next_url),
            resp.status_code,
            redirect_count,
        )
        # Each hop is a fresh request with no Prowlarr headers or cookies copied
        # to the redirect target. Query parameters are used only if Location
        # explicitly includes them.
        current_url = next_url

    content = resp.content
    content_type = _response_content_type(resp)
    final_origin = _safe_url_origin(current_url)
    logger.info(
        "Prowlarr torrent fetch response: diagnostic_id=%s source_type=torrent_url "
        "origin=%s final_origin=%s status=%s content_type=%s bytes=%s "
        "redirected=%s redirect_count=%s content_disposition=%s",
        diagnostic_id,
        initial_origin,
        final_origin,
        resp.status_code,
        content_type or "unknown",
        len(content),
        bool(redirect_count),
        redirect_count,
        bool(resp.headers.get("Content-Disposition")),
    )

    if resp.status_code == 404:
        raise _ProwlarrFetchError("PROWLARR_TORRENT_NOT_FOUND", "Torrent not found on indexer (404)")
    if resp.status_code != 200:
        raise _ProwlarrFetchError("PROWLARR_DOWNLOAD_FAILED", f"Indexer returned HTTP {resp.status_code}")

    if len(content) > _TORRENT_MAX_BYTES:
        raise _ProwlarrFetchError("PROWLARR_DOWNLOAD_FAILED", "Downloaded content exceeds size limit")
    if not content:
        raise _ProwlarrFetchError("PROWLARR_INVALID_TORRENT", "Downloaded torrent file is empty")
    if _looks_like_html(content, content_type):
        raise _ProwlarrFetchError(
            "PROWLARR_INVALID_TORRENT",
            "The download returned an HTML page instead of a torrent file.",
        )
    return _ProwlarrFetchResult(torrent_bytes=content)


def _is_valid_torrent(data: bytes) -> bool:
    """Bencoded .torrent dicts always start with 'd'."""
    return len(data) >= 4 and data[:1] == b"d"


def _safe_torrent_name(title: str | None) -> str:
    name = str(title or "prowlarr").strip()
    safe = secure_filename(name) or "prowlarr"
    return safe[:80]


def _svc():
    return current_app.config["PROWLARR_CONFIG_SERVICE_V2"]


def _cache():
    return current_app.config.get("PROWLARR_RESULT_CACHE_V2")


def _client_factory():
    return current_app.config.get("PROWLARR_CLIENT_FACTORY", ProwlarrClient)


def _period_cutoff(period: str) -> datetime | None:
    now = datetime.now(timezone.utc)
    if period == "today":
        return now.replace(hour=0, minute=0, second=0, microsecond=0)
    if period == "week":
        return now - timedelta(days=7)
    if period == "month":
        return now - timedelta(days=30)
    return None  # 'all' — no cutoff


def _filter_by_period(results: list, period: str) -> list:
    cutoff = _period_cutoff(period)
    if cutoff is None:
        return results
    out = []
    for r in results:
        pub = r.get("publish_date")
        if not pub:
            out.append(r)  # keep results with no date
            continue
        try:
            pub_dt = datetime.fromisoformat(str(pub).replace("Z", "+00:00"))
            if pub_dt.tzinfo is None:
                pub_dt = pub_dt.replace(tzinfo=timezone.utc)
            if pub_dt >= cutoff:
                out.append(r)
        except (ValueError, AttributeError):
            out.append(r)  # keep unparseable dates
    return out


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _parse_pub_date(pub: object) -> datetime:
    try:
        dt = datetime.fromisoformat(str(pub).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, AttributeError):
        return _EPOCH


def _sort_by_date_desc(results: list) -> list:
    """Sort newest-first. Results with no/unparseable date sort last."""
    return sorted(results, key=lambda r: _parse_pub_date(r.get("publish_date")), reverse=True)


def _error(message: str, code: int = 400, error_code: str | None = None):
    body = {"error": message}
    if error_code:
        body["code"] = error_code
    return jsonify(body), code


def _resolve_or_error(svc, user_id: str):
    """Returns (effective, None) or (None, error_response)."""
    effective = svc.resolve_effective_config(user_id)
    if not effective.available:
        return None, _error("Prowlarr is not configured", 400, "PROWLARR_NOT_CONFIGURED")
    return effective, None


def _build_client(svc, effective):
    api_key = svc.get_decrypted_api_key(effective.config)
    return _client_factory()(effective.config.base_url, api_key)


# ── GET /status ────────────────────────────────────────────────────────────────

@prowlarr_search_bp.get("/status")
def get_prowlarr_status():
    ctx = get_user_context()
    svc = _svc()
    effective = svc.resolve_effective_config(ctx.user_id)

    if not effective.available:
        return jsonify({"available": False, "source": "none"})

    client = _build_client(svc, effective)
    try:
        info = client.test_connection()
    except ProwlarrClientError as exc:
        logger.warning("Prowlarr status check failed: %s", exc.message)
        return jsonify({
            "available": False,
            "source": effective.source,
            "error": exc.message,
        })

    return jsonify({
        "available": True,
        "source": effective.source,
        "base_url": effective.config.base_url,
        "version": info["version"],
        "active_indexers": info["active_indexers"],
    })


# ── GET /indexers ──────────────────────────────────────────────────────────────

@prowlarr_search_bp.get("/indexers")
def get_prowlarr_indexers():
    ctx = get_user_context()
    svc = _svc()
    effective, err = _resolve_or_error(svc, ctx.user_id)
    if err:
        return err

    client = _build_client(svc, effective)
    try:
        indexers = client.get_indexers()
    except ProwlarrClientError as exc:
        logger.warning("Prowlarr indexers fetch failed: %s", exc.message)
        return _error(exc.message, 502, exc.code)

    return jsonify(indexers)


# ── POST /search ───────────────────────────────────────────────────────────────

@prowlarr_search_bp.post("/search")
def search_prowlarr():
    ctx = get_user_context()
    svc = _svc()
    effective, err = _resolve_or_error(svc, ctx.user_id)
    if err:
        return err

    data = request.get_json(silent=True) or {}
    query = str(data.get("query", "")).strip()

    period = str(data.get("period") or "all").strip().lower()
    if period not in ("today", "week", "month", "all"):
        period = "all"

    # Empty query without a period scope is too broad — block it.
    if not query and period == "all":
        return _error(
            "A search query is required when period is 'all'",
            400,
            "PROWLARR_EMPTY_QUERY_NO_PERIOD",
        )

    categories = data.get("categories") or []
    indexer_ids = data.get("indexer_ids") or []

    # limit/offset are Link2NAS-side pagination params — NOT forwarded to Prowlarr.
    try:
        limit = int(data.get("limit") or 25)
        if limit < 1 or limit > 100:
            limit = 25
    except (ValueError, TypeError):
        limit = 25
    try:
        offset = int(data.get("offset") or 0)
        if offset < 0:
            offset = 0
    except (ValueError, TypeError):
        offset = 0

    min_seeders = data.get("min_seeders")
    if min_seeders is not None:
        try:
            min_seeders = int(min_seeders)
        except (ValueError, TypeError):
            min_seeders = None

    cache = _cache()
    if cache is None:
        return _error("Search is temporarily unavailable", 503, "PROWLARR_CACHE_UNAVAILABLE")

    client = _build_client(svc, effective)
    try:
        # Fetch all results from Prowlarr — no Offset (Prowlarr ignores it in practice).
        # Pagination is applied locally after period filtering.
        raw_results = client.search(
            query,
            categories=categories or None,
            indexer_ids=indexer_ids or None,
            min_seeders=min_seeders,
        )
    except ProwlarrClientError as exc:
        logger.warning("Prowlarr search failed: %s", exc.message)
        return _error(exc.message, 502, exc.code)

    filtered = _sort_by_date_desc(_filter_by_period(raw_results, period))
    total_filtered = len(filtered)

    paged = filtered[offset:offset + limit]
    has_next = (offset + limit) < total_filtered

    safe_results = cache.store_results(paged, ctx.user_id)
    return jsonify({
        "source": effective.source,
        "results": safe_results,
        "total_filtered": total_filtered,
        "has_next": has_next,
        "limit": limit,
        "offset": offset,
    })


# ── POST /jobs ─────────────────────────────────────────────────────────────────

@prowlarr_search_bp.post("/jobs")
def create_job_from_prowlarr_result():
    ctx = get_user_context()
    diagnostic_id = uuid4().hex

    cache = _cache()
    if cache is None:
        return _error("Search is temporarily unavailable", 503, "PROWLARR_CACHE_UNAVAILABLE")

    data = request.get_json(silent=True) or {}
    result_id = str(data.get("result_id") or "").strip()
    if not result_id:
        return _error("result_id is required")

    cached = cache.get_for_user(result_id, ctx.user_id)
    if cached is None:
        return _error("Result not found or has expired. Please search again.", 404, "PROWLARR_RESULT_NOT_FOUND")

    # real_magnet_url is the first genuine magnet:? URI found across magnet_url,
    # download_url, and guid (resolved server-side by the cache).
    # real_torrent_url is download_url only when it's an HTTP(S) URL — never a redirect.
    is_real_magnet = bool(cached.real_magnet_url)
    if not is_real_magnet and not cached.real_torrent_url:
        return _error("This result has no downloadable URL.", 400, "PROWLARR_NO_URL")

    provider_name = data.get("provider_name") or None
    provider_config_id = data.get("provider_config_id") or None
    destination_name = data.get("destination_name") or None
    destination_config_id = data.get("destination_config_id") or None

    svc = current_app.config["JOB_SERVICE_V2"]
    source_type = "magnet" if is_real_magnet else "torrent_url"
    logger.info(
        "Prowlarr add requested: diagnostic_id=%s user=%s provider_ref=%s source_type=%s origin=%s",
        diagnostic_id,
        ctx.user_id,
        provider_config_id or provider_name or "default",
        source_type,
        _safe_url_origin(cached.real_torrent_url) if cached.real_torrent_url else "n/a",
    )

    try:
        # Resolve user's default destination; fall back to links-only if none configured.
        try:
            resolved_dest_name, resolved_dest_config_id = _resolve_destination_ref_for_request(
                ctx, destination_name, destination_config_id, send_to_destination=True
            )
        except DestinationConfigNotFoundError:
            resolved_dest_name, resolved_dest_config_id = None, None

        if is_real_magnet:
            # Validated magnet:? URI (may come from magnet_url, download_url, or guid).
            job = svc.create_job(
                context=ctx,
                source_type="magnet",
                source_value=cached.real_magnet_url,
                provider_name=provider_name,
                provider_config_id=provider_config_id,
                destination_name=resolved_dest_name,
                destination_config_id=resolved_dest_config_id,
            )
        else:
            # No real magnet found: fetch the .torrent server-side via real_torrent_url
            # so the provider never receives the Prowlarr URL or its embedded credentials.
            try:
                fetch_result = _resolve_prowlarr_download(
                    cached.real_torrent_url,
                    diagnostic_id=diagnostic_id,
                )
            except _ProwlarrFetchError as exc:
                logger.warning(
                    "Prowlarr torrent fetch failed: diagnostic_id=%s source_type=torrent_url "
                    "origin=%s code=%s message=%s",
                    diagnostic_id,
                    _safe_url_origin(cached.real_torrent_url),
                    exc.code,
                    exc.message,
                )
                status_code = 422 if exc.code == "PROWLARR_INVALID_TORRENT" else 502
                return _error(exc.message, status_code, exc.code)

            if fetch_result.magnet_url is not None:
                source_type = "magnet"
                job = svc.create_job(
                    context=ctx,
                    source_type="magnet",
                    source_value=fetch_result.magnet_url,
                    provider_name=provider_name,
                    provider_config_id=provider_config_id,
                    destination_name=resolved_dest_name,
                    destination_config_id=resolved_dest_config_id,
                )
                torrent_bytes = None
            else:
                torrent_bytes = fetch_result.torrent_bytes

            if torrent_bytes is not None and not _is_valid_torrent(torrent_bytes):
                logger.warning(
                    "Prowlarr torrent validation failed: diagnostic_id=%s source_type=torrent_url "
                    "origin=%s bytes=%s reason=invalid_bencode_prefix",
                    diagnostic_id,
                    _safe_url_origin(cached.real_torrent_url),
                    len(torrent_bytes),
                )
                return _error(
                    "The downloaded content is not a valid torrent file.",
                    422,
                    "PROWLARR_INVALID_TORRENT",
                )

            if torrent_bytes is not None:
                settings = current_app.config["SETTINGS"]
                temp_dir = Path(settings.TEMP_DIR)
                temp_dir.mkdir(parents=True, exist_ok=True)
                safe_name = _safe_torrent_name(cached.title) + ".torrent"
                temp_path = temp_dir / f"{uuid4().hex}_{safe_name}"

                try:
                    temp_path.write_bytes(torrent_bytes)
                    job, _ = svc.create_torrent_file_job(
                        context=ctx,
                        uploaded_path=str(temp_path),
                        provider_name=provider_name,
                        provider_config_id=provider_config_id,
                        destination_name=resolved_dest_name,
                        destination_config_id=resolved_dest_config_id,
                    )
                finally:
                    temp_path.unlink(missing_ok=True)

        logger.info(
            "Prowlarr job created: diagnostic_id=%s job_id=%s provider=%s source_type=%s user=%s",
            diagnostic_id,
            job.id,
            job.provider_name or provider_name or "default",
            job.source_type,
            ctx.user_id,
        )

    except Exception as exc:
        logger.exception(
            "Prowlarr job creation failed: diagnostic_id=%s provider_ref=%s source_type=%s "
            "exception_type=%s",
            diagnostic_id,
            provider_config_id or provider_name or "default",
            source_type,
            type(exc).__name__,
        )
        if isinstance(exc, (
            DestinationConfigNotFoundError,
            DestinationConfigDisabledError,
            UnknownDestinationError,
            DestinationPermissionError,
            DestinationPermissionUnavailableError,
        )):
            return _handle_destination_exception(exc)
        return _handle_provider_exception(exc)

    # Auto-start: call the existing start mechanism immediately after creation.
    # If start fails the job is preserved; return partial success so the frontend
    # can display a clear message and still link to the job.
    started = False
    start_error_msg: str | None = None
    try:
        logger.info(
            "Prowlarr job auto-start requested: diagnostic_id=%s job_id=%s provider=%s "
            "source_type=%s",
            diagnostic_id,
            job.id,
            job.provider_name or provider_name or "default",
            job.source_type,
        )
        started_job = svc.start_job(ctx, job.id)
        if started_job is not None:
            job = started_job
            started = True
    except Exception as start_exc:
        logger.exception(
            "Prowlarr job auto-start failed: diagnostic_id=%s job_id=%s provider=%s "
            "source_type=%s exception_type=%s",
            diagnostic_id,
            job.id,
            job.provider_name or provider_name or "default",
            job.source_type,
            type(start_exc).__name__,
        )
        if is_provider_client_error(start_exc):
            start_error_msg = safe_provider_error_message(start_exc)
        elif isinstance(start_exc, (ValueError, RuntimeError)):
            start_error_msg = str(start_exc)
        else:
            start_error_msg = "Auto-start failed"

    # Ensure cached.title is visible in Jobs list/detail as a display name.
    # The serializer reads provider_payload.get("name") → filename → jobName().
    # We only write it if the provider hasn't already set a better name.
    if cached.title:
        try:
            payload = json.loads(job.provider_payload_json or "{}") or {}
            if not payload.get("filename") and not payload.get("name"):
                payload["name"] = cached.title
                job.provider_payload_json = json.dumps(payload)
                job.updated_at = _utc_now()
                svc.job_repository.update_provider_state(job)
        except Exception:
            pass  # Non-fatal: display falls back to id

    resp: dict = {
        "id": job.id,
        "status": job.status,
        "source_type": job.source_type,
        "started": started,
    }
    if start_error_msg is not None:
        resp["start_error"] = start_error_msg
    return jsonify(resp), 201
