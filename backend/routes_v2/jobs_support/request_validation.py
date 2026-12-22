from flask import current_app

from backend.services_v2.destination_factory import DestinationConfigNotFoundError
from backend.services_v2.destination_registry import DESTINATION_ALL_KEYS
from backend.services_v2.provider_registry import PROVIDER_KEYS
from backend.routes_v2.jobs_support.errors import _error

ALLOWED_SOURCE_TYPES = {"magnet", "torrent_file", "direct_link"}
ALLOWED_PROVIDERS = PROVIDER_KEYS
ALLOWED_DESTINATIONS = DESTINATION_ALL_KEYS | {"links_only"}


def validate_provider_name(provider_name):
    if provider_name is not None and provider_name not in ALLOWED_PROVIDERS:
        return _error("invalid provider_name")
    return None


def validate_destination_name(destination_name):
    if destination_name is not None and destination_name not in ALLOWED_DESTINATIONS:
        return _error("invalid destination_name")
    return None


def _resolve_destination_ref_for_request(
    ctx,
    destination_name,
    destination_config_id,
    send_to_destination: bool,
):
    if destination_name == "links_only":
        return None, None

    if destination_config_id:
        return None, destination_config_id

    if destination_name:
        return destination_name, None

    if not send_to_destination:
        return None, None

    destination_factory = current_app.config["USER_DESTINATION_FACTORY_V2"]
    resolved = destination_factory.resolve_destination_for_user(
        user_id=ctx.user_id,
        destination_name=None,
    )

    if resolved.config is None:
        raise DestinationConfigNotFoundError("No default destination config found")

    return None, resolved.destination_config_id
