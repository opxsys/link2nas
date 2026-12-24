"""GET /api/v2/jobs/page: parameters, facets and the light representation of a job."""

import json
from dataclasses import dataclass

from backend.repositories.job_list_mixin import SORT_ORDERS
from backend.services_v2.job_support.activity import recent_since
from backend.services_v2.job_support.list_fields import search_key
from backend.services_v2.job_support.listing import matching_statuses

PAGE_SIZES = (25, 50, 100, 200)
DEFAULT_PAGE_SIZE = 50
MAX_PAGE = 10**9
MAX_TEXT = 500
DONE_STATUSES = {"downloaded", "ready", "completed"}


class PageParameterError(ValueError):
    pass


@dataclass(frozen=True)
class PageRequest:
    page: int = 1
    per_page: int = DEFAULT_PAGE_SIZE
    search: str = ""
    status: str = ""
    provider: str = ""
    destination: str = ""
    sort: str = "created_at"
    order: str = "desc"


def _integer(args, name: str, default: int) -> int:
    raw = args.get(name)
    if raw is None or raw == "":
        return default
    if not (raw.isascii() and raw.isdigit() and len(raw) <= 10):
        raise PageParameterError(f"{name} must be a positive integer")
    return int(raw)


def _text(args, name: str) -> str:
    value = args.get(name) or ""
    if len(value) > MAX_TEXT or "\x00" in value:
        raise PageParameterError(f"invalid {name}")
    return value


def parse_page_request(args) -> PageRequest:
    page = _integer(args, "page", 1)
    per_page = _integer(args, "per_page", DEFAULT_PAGE_SIZE)
    sort = args.get("sort") or "created_at"
    order = args.get("order") or "desc"

    if not 1 <= page <= MAX_PAGE:
        raise PageParameterError("page is out of range")
    if per_page not in PAGE_SIZES:
        raise PageParameterError(f"per_page must be one of {', '.join(map(str, PAGE_SIZES))}")
    if sort not in SORT_ORDERS:
        raise PageParameterError(f"sort must be one of {', '.join(SORT_ORDERS)}")
    if order not in ("asc", "desc"):
        raise PageParameterError("order must be asc or desc")

    return PageRequest(
        page=page, per_page=per_page, sort=sort, order=order,
        search=_text(args, "q").strip(), status=_text(args, "status"),
        provider=_text(args, "provider"), destination=_text(args, "destination"),
    )


def _normalized(status) -> str:
    return str(status or "").strip().lower()


def _facet(counts: dict) -> list[dict]:
    return [{"value": value, "count": counts[value]} for value in sorted(counts) if value]


def summarize(groups: list, request: PageRequest) -> tuple[int, dict, list[str] | None]:
    """Total, facets and stored statuses to select, from the search's groups.

    A facet ignores its own filter and applies the others, so that the other
    choices stay visible once one is picked.
    """
    statuses = None
    if request.status:
        statuses = matching_statuses(sorted({group[0] for group in groups}), request.status)

    total, facets = 0, {"statuses": {}, "providers": {}, "destinations": {}}
    for status, provider, destination, count in groups:
        matches = (
            statuses is None or status in statuses,
            not request.provider or provider == request.provider,
            not request.destination or destination == request.destination,
        )
        if all(matches):
            total += count
        for index, (name, value) in enumerate(
                (("statuses", _normalized(status)), ("providers", provider), ("destinations", destination))):
            if all(match for other, match in enumerate(matches) if other != index):
                facets[name][value] = facets[name].get(value, 0) + count

    return total, {name: _facet(counts) for name, counts in facets.items()}, statuses


def _progress(row: dict):
    try:
        payload = json.loads(row["provider_payload_json"] or "{}")
        progress = payload.get("progress") if isinstance(payload, dict) else None
    except (ValueError, TypeError, RecursionError):
        progress = None
    if progress is None:
        return 100 if row["status"] in DONE_STATUSES else 0
    return progress


def list_item(row: dict) -> dict:
    """No source value, payload, link or path."""
    return {
        "id": row["id"],
        "name": row["display_name"] or row["id"],
        "source_type": row["source_type"],
        "status": row["status"],
        "provider_name": row["provider_name"],
        "provider_profile_name": row["provider_profile_name"],
        "destination_name": row["destination_name"],
        "destination_profile_name": row["destination_profile_name"],
        "destination_status": row["destination_status"],
        "destination_progress": int(row["destination_progress"] or 0),
        "files_count": row["files_count"] or 0,
        "filesize": row["total_size"],
        "progress": _progress(row),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def build_job_page(repository, user_id: str, request: PageRequest) -> dict:
    search = search_key(request.search)
    total, facets, statuses = summarize(repository.group_for_list(user_id, search), request)
    offset = (request.page - 1) * request.per_page

    rows = []
    if offset < total:
        rows = repository.page_for_list(
            user_id, search, statuses=statuses, provider=request.provider,
            destination=request.destination, sort=request.sort, descending=request.order == "desc",
            limit=request.per_page, offset=offset,
        )

    return {
        "items": [list_item(row) for row in rows],
        "total": total,
        "page": request.page,
        "per_page": request.per_page,
        "pages": -(-total // request.per_page),
        "sort": request.sort,
        "order": request.order,
        "facets": facets,
        # Over all of the user's jobs, whatever the page shows: how fast to poll.
        "active": repository.has_active_jobs(user_id, recent_since()),
    }
