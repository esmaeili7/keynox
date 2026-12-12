import math
from collections.abc import Mapping
from typing import Any, List

from starlette.routing import compile_path

from keynox.conf import APIEndpoint, MAX_PERMISSION_COUNT, MAX_PERMISSION_LENGTH


def valid_permissions(permissions: Any) -> bool:
    if not isinstance(permissions, list) or len(permissions) > MAX_PERMISSION_COUNT:
        return False

    for item in permissions:
        if not isinstance(item, str):
            return False

        if not 0 < len(item) <= MAX_PERMISSION_LENGTH:
            return False

        if not item.strip() == item:
            return False

    return True


def claim(data: Mapping[str, Any], path: str) -> Any:
    """Read a dot-separated claim path, returning `None` if it is missing."""

    value: Any = data

    for part in path.split("."):
        if not isinstance(value, Mapping):
            return None

        value = value.get(part)

    return value


def valid_endpoints(api_endpoint_list: List[APIEndpoint]) -> dict:
    """Index permissions and compiled routes by method and declared template."""

    valid_endpoints: dict[tuple[str, str], tuple[str, Any]] = {}

    for endpoint in api_endpoint_list:
        key = (endpoint.method.upper(), endpoint.route)

        if key in valid_endpoints:
            raise ValueError(f"Duplicate API endpoint: {key}")

        pattern, route_format, _ = compile_path(endpoint.route)
        valid_endpoints[key] = (endpoint.name, (pattern, route_format))

    return valid_endpoints


def check_jwks_allowed_hosts(hosts: set[str] | None) -> set[str] | None:
    """Normalize allowed hostnames. An empty input leaves the allowlist unset."""

    return {host.lower().strip() for host in hosts} if hosts else None


def finite_number(value: Any) -> bool:
    return type(value) is int or (type(value) is float and math.isfinite(value))
