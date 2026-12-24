"""What serialize_job() needs from the current user, read once per HTTP request.

A route builds one context and passes it to every job it serializes. Nothing is
kept between requests, so a context never crosses users or outlives a change.
"""

from dataclasses import dataclass

from flask import current_app

from backend.services_v2.destination_registry import DESTINATION_ALIAS_KEYS, DESTINATION_KEYS
from backend.services_v2.user_context import UserContext


@dataclass(frozen=True)
class SerializationContext:
    user_id: str
    provider_configs: list[dict]
    provider_names: list[str]
    provider_config_ids: set[str]
    destination_configs: list[dict]
    destination_names: list[str]
    destination_config_ids: set[str]


def _active_provider_configs(ctx) -> list[dict]:
    factory = current_app.config.get("USER_PROVIDER_FACTORY_V2")
    if not factory:
        return []

    try:
        configs = factory.list_enabled_provider_configs_for_user(ctx.user_id)
    except Exception:
        return []

    return [
        {
            "id": config.id,
            "name": config.name,
            "provider_type": config.provider_type,
            "provider_name": config.provider_type,
            "is_default": config.is_default,
        }
        for config in configs
    ]


def _active_real_destination_configs(ctx) -> list[dict]:
    factory = current_app.config.get("USER_DESTINATION_FACTORY_V2")
    if factory:
        try:
            configs = factory.list_enabled_destination_configs_for_user(ctx.user_id)
        except Exception:
            configs = []
    else:
        service = current_app.config.get("DESTINATION_CONFIG_SERVICE_V2")
        if not service:
            return []

        try:
            configs = service.list_destination_configs(ctx)
        except Exception:
            return []

        configs = [config for config in configs if config.is_enabled]

    result = []

    for config in configs:
        destination_type = DESTINATION_ALIAS_KEYS.get(config.destination_type, config.destination_type)

        if destination_type not in DESTINATION_KEYS:
            continue

        result.append({
            "id": config.id,
            "name": config.name,
            "destination_type": destination_type,
            "destination_name": destination_type,
            "is_default": config.is_default,
        })

    return result


def _distinct(configs: list[dict], key: str) -> list[str]:
    return list(dict.fromkeys(config[key] for config in configs if config.get(key)))


def _ids(configs: list[dict]) -> set[str]:
    return {str(config["id"]) for config in configs if config.get("id")}


def build_serialization_context(ctx: UserContext) -> SerializationContext:
    providers = _active_provider_configs(ctx)
    destinations = _active_real_destination_configs(ctx)

    return SerializationContext(
        user_id=ctx.user_id,
        provider_configs=providers,
        provider_names=_distinct(providers, "provider_type"),
        provider_config_ids=_ids(providers),
        destination_configs=destinations,
        destination_names=_distinct(destinations, "destination_type"),
        destination_config_ids=_ids(destinations),
    )
