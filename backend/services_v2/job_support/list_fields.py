"""The values the job list shows, searches and sorts, derived from a job's sources.

Name, size and file count follow what GET /api/v2/jobs returns and how the
interface names a job (frontend-next/src/pages/Jobs/jobs.types.ts). They are
stored in columns so that SQL can use them. Deriving never raises: a job must
be written whatever its provider sent.
"""

import json
import math
import re
import unicodedata
from typing import NamedTuple
from urllib.parse import unquote_to_bytes, urlsplit

# Keeps a row within PostgreSQL's index entry limit.
MAX_NAME_LENGTH = 500
MAX_SIZE = 2**63 - 1


class ListFields(NamedTuple):
    display_name: str
    search_name: str
    total_size: int | None
    files_count: int


def search_key(text: str) -> str:
    """Case-insensitive form of a name or a search term. Accents are kept."""
    return unicodedata.normalize("NFC", text).casefold()


def _clean(value) -> str:
    # PostgreSQL refuses NUL, and neither database stores a lone surrogate.
    return str(value).replace("\x00", "").encode("utf-8", "replace").decode("utf-8")[:MAX_NAME_LENGTH]


def _json(text, expected: type):
    try:
        value = json.loads(text) if text else None
    except (ValueError, TypeError, RecursionError):
        value = None
    return value if isinstance(value, expected) else expected()


def _magnet_name(value: str) -> str | None:
    match = re.search(r"[?&]dn=([^&]+)", value)
    if not match:
        return None
    text = match.group(1).replace("+", " ")
    # decodeURIComponent refuses what unquote would accept.
    if re.search(r"%(?![0-9A-Fa-f]{2})", text):
        return None
    try:
        return unquote_to_bytes(text).decode("utf-8")
    except UnicodeError:
        return None


def _link_label(value: str) -> str | None:
    """A safe name for a link: its host only. Any other part may hold a token."""
    try:
        parts = urlsplit(value if "://" in value else "//" + value)
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not host or "." not in host or any(c.isspace() for c in host):
        return None
    return f"{host}:{port}/…" if port else f"{host}/…"


def _display_name(job_id: str, source_type: str, source_value: str, filename) -> str:
    if filename:
        # A provider may hand the link back as the file name.
        text = str(filename)
        return (_link_label(text) or job_id) if "://" in text else text
    value = str(source_value or "")
    if source_type == "magnet" or value.lower().startswith("magnet:"):
        return _magnet_name(value) or job_id
    if source_type == "torrent_file" or not value:
        return job_id
    return _link_label(value) or job_id


def _size(value) -> int | None:
    try:
        number = float(value) if isinstance(value, str) else value
        if isinstance(number, float) and not math.isfinite(number):
            return None
        number = int(number)
    except (ValueError, TypeError, OverflowError):
        return None
    return number if 0 < number <= MAX_SIZE else None


def derive_list_fields(*, job_id: str, source_type: str, source_value: str,
                       provider_payload_json: str | None, output_links_json: str | None) -> ListFields:
    payload = _json(provider_payload_json, dict)
    links = [item for item in _json(output_links_json, list) if isinstance(item, dict)]
    first = links[0] if links else {}
    files = payload.get("files")

    name = _clean(_display_name(
        job_id, source_type, source_value,
        payload.get("filename") or payload.get("name") or first.get("filename"),
    )) or job_id
    size = payload.get("bytes") or payload.get("filesize") or payload.get("size") or first.get("filesize")
    if isinstance(files, list) and files:
        count = sum(isinstance(item, dict) for item in files)
    else:
        count = len(links)

    return ListFields(name, search_key(name)[:MAX_NAME_LENGTH], _size(size), count)
