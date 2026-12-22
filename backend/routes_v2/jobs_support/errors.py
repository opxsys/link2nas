import logging

from flask import jsonify

from backend.services_v2.destination_factory import (
    DestinationConfigDisabledError,
    DestinationConfigNotFoundError,
    UnknownDestinationError,
)

from backend.services_v2.destination_permissions import (
    DestinationPermissionError,
    DestinationPermissionUnavailableError,
)

from backend.services_v2.provider_factory import (
    ProviderConfigDisabledError,
    ProviderConfigNotFoundError,
    UnknownProviderError,
)

from backend.services_v2.destinations.synology_destination import SynologyDestinationError

# Re-exported so existing callers (create_routes, lifecycle_routes, tests) keep working.
from backend.services_v2.job_support.provider_failure import (  # noqa: F401
    safe_provider_error_message,
    is_persistable_provider_error,
    is_provider_client_error,
)
from backend.services_v2.job_support.destination_failure import (  # noqa: F401
    safe_destination_error_message,
    is_destination_client_error,
    is_persistable_destination_error,
    DESTINATION_ERROR_STATUS,
)

logger = logging.getLogger(__name__)

# Provider/API errors that are expected application-level failures must not use
# 5xx so that reverse proxies (Cloudflare, nginx) pass the JSON body through
# instead of substituting their own error page.
PROVIDER_ERROR_STATUS = 422


def _error(message: str, status_code: int = 400):
    return jsonify({"error": message}), status_code


def _permission_error_response(exc):
    """403 for a refusal, 503 when permissions could not be read, else None."""
    if isinstance(exc, DestinationPermissionError):
        return _error(str(exc), 403)

    if isinstance(exc, DestinationPermissionUnavailableError):
        return _error(str(exc), 503)

    return None


def _handle_provider_exception(exc):
    if response := _permission_error_response(exc):
        return response

    if isinstance(exc, ValueError):
        return _error(str(exc), 400)

    if isinstance(exc, (
        ProviderConfigNotFoundError,
        ProviderConfigDisabledError,
        UnknownProviderError,
    )):
        return _error(str(exc), 400)

    if is_provider_client_error(exc):
        return _error(safe_provider_error_message(exc), PROVIDER_ERROR_STATUS)

    if isinstance(exc, RuntimeError):
        return _error(str(exc), 500)

    raise exc


def _handle_destination_exception(exc):
    if response := _permission_error_response(exc):
        return response

    if isinstance(exc, ValueError):
        return _error(str(exc), 400)

    if isinstance(exc, RuntimeError):
        return _error(str(exc), 500)

    if isinstance(exc, (
        DestinationConfigNotFoundError,
        DestinationConfigDisabledError,
        UnknownDestinationError,
    )):
        return _error(str(exc), 400)

    if is_destination_client_error(exc):
        return _error(safe_destination_error_message(exc), DESTINATION_ERROR_STATUS)

    raise exc
