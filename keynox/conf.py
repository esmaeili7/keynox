from __future__ import annotations

import math
import re
import uuid
from dataclasses import dataclass, field, fields
from functools import lru_cache
from typing import ClassVar, List, TypeVar
from urllib.parse import unquote

from fastapi.security import HTTPBearer, OAuth2PasswordBearer
from pydantic import TypeAdapter

SECURITY = OAuth2PasswordBearer(tokenUrl="login", auto_error=False)
BEARER_SCHEME = HTTPBearer(auto_error=False)

PERMISSION = TypeVar("Permission", bound=str)
SUPPORTED_ALGORITHMS = frozenset({"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"})
JWK_PRIVATE_PARAMS = {"d", "p", "q", "dp", "dq", "qi", "oth"}

MAX_TOKEN_LENGTH = 16_384
MAX_JWKS_SIZE = 1_048_576
MAX_JWKS_KEYS = 100
MAX_RESOLVED_KEYS = 128
MAX_PERMISSION_COUNT = 100
MAX_PERMISSION_LENGTH = 128
MAX_USER_ID_LENGTH = 256
MAX_USERNAME_LENGTH = 256
UNKNOWN_KID_REFRESH_INTERVAL = 5.0
AUDIT_EVENT_TTL = 86_400


@dataclass(slots=True)
class APIEndpoint:
    """
    Bind a permission name to an HTTP method and registered route template.
    Include any router prefix and parameter converters in the template.
    """

    ALLOWED_METHODS: ClassVar[frozenset[str]] = frozenset(
        {
            "GET",
            "POST",
            "PUT",
            "PATCH",
            "DELETE",
            "HEAD",
            "OPTIONS",
        }
    )

    name: str
    method: str
    route: str

    def __post_init__(self) -> None:
        self.method = self.method.upper()
        self.validate_route()

        if self.method not in self.ALLOWED_METHODS:
            raise ValueError(f"Unsupported HTTP method: {self.method}")

    def validate_route(self) -> None:
        """Validate the route against malformed or unsafe URL paths."""

        route = self.route

        if not route:
            raise ValueError("Route cannot be empty.")

        if not route.startswith("/") or route.startswith("//"):
            raise ValueError("Route must start with a single '/'.")

        if any(char.isspace() for char in route):
            raise ValueError("Route cannot contain whitespace.")

        if any(char in route for char in "?#\\"):
            raise ValueError("Route cannot contain query strings, fragments, or backslashes.")

        if re.search(r"%(?![0-9a-fA-F]{2})", route):
            raise ValueError("Route contains invalid URL encoding.")

        decoded_route = unquote(route)

        if any(segment in {".", ".."} for segment in decoded_route.split("/")):
            raise ValueError("Route cannot contain dot segments.")

        if any(ord(char) < 32 or ord(char) == 127 for char in decoded_route):
            raise ValueError("Route cannot contain control characters.")


@dataclass(slots=True)
class RedisConfig:
    """Contains Redis connection settings and optional authentication credentials."""

    host: str = "localhost"
    port: int = 6379
    db: int = 0
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    socket_connect_timeout: float = 5.0
    socket_timeout: float = 5.0

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("Redis host cannot be empty.")

        self.host = self.host.strip()

        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise TypeError("Redis port must be an integer.")

        if not 1 <= self.port <= 65535:
            raise ValueError("Redis port must be between 1 and 65535.")

        if isinstance(self.db, bool) or not isinstance(self.db, int):
            raise TypeError("Redis database must be an integer.")

        if self.db < 0:
            raise ValueError("Redis database cannot be negative.")

        if self.username is not None:
            self.username = self.username.strip()

            if not self.username:
                raise ValueError("Redis username cannot be empty.")

        if self.password is not None and not self.password:
            raise ValueError("Redis password cannot be empty.")

        if (
            isinstance(self.socket_connect_timeout, bool)
            or not isinstance(self.socket_connect_timeout, (int, float))
            or not math.isfinite(self.socket_connect_timeout)
            or self.socket_connect_timeout <= 0
        ):
            raise ValueError("socket_connect_timeout must be a positive finite number.")

        if (
            isinstance(self.socket_timeout, bool)
            or not isinstance(self.socket_timeout, (int, float))
            or not math.isfinite(self.socket_timeout)
            or self.socket_timeout <= 0
        ):
            raise ValueError("socket_timeout must be a positive finite number.")


@dataclass(slots=True)
class ClaimMapping:
    """Map identity fields to JWT claims using dots for nested objects."""

    uid: str = "sub"
    username: str = "preferred_username"
    permissions: str = "permissions"
    wallet_balance: str = "wallet_info.amount"

    def __post_init__(self) -> None:
        for claim_field in fields(self):
            name = claim_field.name
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"Claim mapping '{name}' cannot be empty.")

            setattr(self, name, value.strip())


@dataclass(slots=True)
class TokenConfig:
    """
    Configure JWT verification, claim extraction, and JWKS caching.

    An issuer or audience of `None` skips the corresponding check.
    `require_exp` controls whether the expiration claim must be present.
    """

    jwks_url: str
    decode_algorithms: list[str] = field(default_factory=lambda: ["RS256"])
    decode_audience: str | None = "endpoint"
    decode_issuer: str | None = "pubkey"
    claims: ClaimMapping | None = None
    require_exp: bool = True
    jwks_cache_ttl: float = 300.0

    def __post_init__(self) -> None:
        if not isinstance(self.jwks_url, str) or not self.jwks_url.strip():
            raise ValueError("jwks_url cannot be empty.")

        self.jwks_url = self.jwks_url.strip()

        if not isinstance(self.decode_algorithms, list) or not self.decode_algorithms:
            raise ValueError("decode_algorithms must be a non-empty list.")

        if any(not isinstance(alg, str) for alg in self.decode_algorithms):
            raise TypeError("JWT algorithms must be strings.")

        unsupported = set(self.decode_algorithms) - SUPPORTED_ALGORITHMS

        if unsupported:
            raise ValueError(
                f"Unsupported JWT algorithms: {sorted(unsupported)}. "
                f"Supported algorithms: {sorted(SUPPORTED_ALGORITHMS)}"
            )

        if (
            isinstance(self.jwks_cache_ttl, bool)
            or not isinstance(self.jwks_cache_ttl, (int, float))
            or not math.isfinite(self.jwks_cache_ttl)
            or self.jwks_cache_ttl <= 0
        ):
            raise ValueError("jwks_cache_ttl must be a positive finite number.")


@dataclass(kw_only=True, slots=True)
class Settings:
    """
    Holds the application's runtime configuration.
    Combines API endpoint, JWT, Redis, and request-level settings
    into a single configuration object.
    """

    token_config: TokenConfig
    api_endpoint_list: List[APIEndpoint]
    redis_config: RedisConfig
    service_name: str = field(default_factory=lambda: f"service-{uuid.uuid4().hex}")
    enforce_wallet: bool | None = None
    upstream_headers: dict[str, str] = field(default_factory=dict, repr=False)
    request_timeout: float = 10.0

    def __post_init__(self) -> None:
        if not self.api_endpoint_list:
            raise ValueError("At least one API endpoint is required.")

        self.service_name = self.service_name.strip()

        if not self.service_name:
            raise ValueError("service_name cannot be empty.")

        if (
            isinstance(self.request_timeout, bool)
            or not isinstance(self.request_timeout, (int, float))
            or not math.isfinite(self.request_timeout)
            or self.request_timeout <= 0
        ):
            raise ValueError("request_timeout must be a positive finite number.")

        if self.enforce_wallet is not None and not isinstance(self.enforce_wallet, bool):
            raise TypeError("enforce_wallet must be a boolean or None.")

        self._validate_upstream_headers()

    def _validate_upstream_headers(self) -> None:
        """Validate upstream HTTP header names and values."""

        if not isinstance(self.upstream_headers, dict):
            raise TypeError("upstream_headers must be a dictionary.")

        header_name_pattern = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

        for name, value in self.upstream_headers.items():
            if not isinstance(name, str) or not header_name_pattern.fullmatch(name):
                raise ValueError(f"Invalid HTTP header name: {name!r}")

            if not isinstance(value, str):
                raise TypeError(f"HTTP header value for {name!r} must be a string.")

            if "\r" in value or "\n" in value:
                raise ValueError(f"HTTP header value for {name!r} cannot contain newlines.")


@lru_cache(maxsize=None)
def _setting_adapter(cls: type[Settings]) -> TypeAdapter:
    """Return a cached Pydantic adapter for the given settings class."""

    return TypeAdapter(cls)
