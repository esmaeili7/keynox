from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import redis
import requests
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials
from jose import JWTError, jwk, jwt
from jose.exceptions import JWKError

from keynox.conf import (
    ClaimMapping,
    Settings,
    AUDIT_EVENT_TTL,
    BEARER_SCHEME,
    JWK_PRIVATE_PARAMS,
    MAX_JWKS_KEYS,
    MAX_JWKS_SIZE,
    MAX_RESOLVED_KEYS,
    MAX_TOKEN_LENGTH,
    MAX_USER_ID_LENGTH,
    MAX_USERNAME_LENGTH,
    PERMISSION,
    SUPPORTED_ALGORITHMS,
    UNKNOWN_KID_REFRESH_INTERVAL,
)
from keynox.exc import (
    Forbidden,
    PaymentRequired,
    ServiceUnavailable,
    Unauthorized,
)
from keynox.utils import (
    check_jwks_allowed_hosts,
    claim,
    finite_number,
    valid_endpoints,
    valid_permissions,
)

LOGGER = logging.getLogger(__name__)


@dataclass(slots=True)
class User:
    """
    Verified identity and permission context for a request.

    `requested` is set after route authorization. `token_exp` is a Unix
    timestamp in seconds when available. `insert_log` controls auditing for
    this identity.
    """

    uid: str | int
    username: str
    permissions: list[PERMISSION]
    requested: PERMISSION | None = None
    wallet_balance: int | float = 0
    insert_log: bool = True
    token_exp: int | None = None


class Security:
    """
    Configure bearer authentication, authorization, and access logging.

    Reuse an instance across routes to share its JWKS cache. A custom
    `token_verifier` receives the raw bearer token and must verify it before
    returning a `User`, including enforcing any applicable expiration.
    With auditing enabled, `event_sink` receives successful access events in
    place of Redis when a callback is supplied.
    """

    def __init__(
        self,
        config: Settings,
        insert_log: bool = True,
        *,
        enforce_permissions: bool = True,
        token_verifier: Callable[[str], User] | None = None,
        event_sink: Callable[[dict[str, Any]], None] | None = None,
        http_session: requests.Session | None = None,
        jwks_allowed_hosts: set[str] | None = None,
        allow_insecure_jwks: bool = False,
    ) -> None:
        self.config = config
        self.token_config = config.token_config
        self.redis_config = config.redis_config
        self.service_name = config.service_name
        self.insert_log = insert_log
        self.enforce_permissions = enforce_permissions
        self.enforce_wallet = config.enforce_wallet is True
        self.token_verifier = token_verifier
        self.event_sink = event_sink
        self.timeout = config.request_timeout
        self.headers = dict(config.upstream_headers)
        self.jwks_allowed_hosts = check_jwks_allowed_hosts(jwks_allowed_hosts)
        self.allow_insecure_jwks = allow_insecure_jwks
        self._http = http_session or requests.Session()
        self._owns_http_session = http_session is None
        self._http.trust_env = False if self._owns_http_session else True
        self._endpoints = valid_endpoints(config.api_endpoint_list)
        self._jwks_lock = threading.RLock()
        self._jwks: list[dict[str, Any]] = []
        self._jwks_fetched_at = 0.0
        self._last_forced_refresh = 0.0
        self._resolved_keys: OrderedDict[tuple[str, str], Any] = OrderedDict()
        self._closed = False
        self._redis = (
            redis.Redis(
                host=self.redis_config.host,
                port=self.redis_config.port,
                db=self.redis_config.db,
                username=self.redis_config.username,
                password=self.redis_config.password,
                decode_responses=True,
                socket_connect_timeout=self.redis_config.socket_connect_timeout,
                socket_timeout=self.redis_config.socket_timeout,
                health_check_interval=30,
            )
            if insert_log and self.redis_config is not None and event_sink is None
            else None
        )

    def access_control(self):
        """
        Return a FastAPI dependency that supplies a verified `User`.

        The dependency applies the configured route and wallet checks, then
        records the access if auditing is enabled for both the instance and
        the user.
        """

        def control(
            request: Request,
            credentials: HTTPAuthorizationCredentials | None = Depends(BEARER_SCHEME),
        ) -> User:
            if credentials is None or credentials.scheme.lower() != "bearer":
                raise Unauthorized("Unauthorized: Missing bearer token")

            token = credentials.credentials

            if not isinstance(token, str) or not token:
                LOGGER.error("The token type must be valid str")
                raise Unauthorized()

            if len(token) > MAX_TOKEN_LENGTH:
                LOGGER.error("Invalid token length")
                raise Unauthorized()

            user = self._verify_token(token)

            if self.enforce_permissions:
                self._authorize_endpoint(user, request)

            if self.enforce_wallet:
                self._wallet_balance_check(user)

            if self.insert_log and user.insert_log:
                self._log_event(user, request)

            return user

        return Depends(control)

    def _verify_token(self, token: str) -> User:
        if self.token_verifier is not None:
            try:
                user = self.token_verifier(token)
            except Exception as exc:
                LOGGER.error(exc.__str__())
                raise Unauthorized()
        else:
            user = self._decode_jwt(token)

        return self._validate_user(user)

    def _decode_jwt(self, token: str) -> User:
        if self.token_config is None:
            raise Unauthorized()

        try:
            header = jwt.get_unverified_header(token)
        except JWTError as exc:
            LOGGER.error(exc.__str__())
            raise Unauthorized()

        if not isinstance(header, dict):
            LOGGER.error("The token header type must be valid dict")
            raise Unauthorized()

        alg = header.get("alg")
        kid = header.get("kid")

        if (
            not isinstance(alg, str)
            or alg not in SUPPORTED_ALGORITHMS
            or alg not in self.token_config.decode_algorithms
        ):
            LOGGER.error("Invalid or unsupported JWT signing algorithm")
            raise Unauthorized()

        if not isinstance(kid, str) or not kid or len(kid) > 256:
            LOGGER.error("Require a unique key identifier")
            raise Unauthorized()

        if header.get("crit"):
            LOGGER.error("Reject unexpected critical or unsupported headers")
            raise Unauthorized()

        key = self._get_jwks_key(kid=kid, alg=alg)
        audience = self.token_config.decode_audience
        issuer = self.token_config.decode_issuer

        try:
            payload = jwt.decode(
                token,
                key,
                algorithms=[alg],
                audience=audience,
                issuer=issuer,
                options={
                    "require_exp": self.token_config.require_exp,
                    "require_aud": audience is not None,
                    "require_iss": issuer is not None,
                    "verify_aud": audience is not None,
                    "verify_iss": issuer is not None,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iat": True,
                },
            )
        except (JWTError, TypeError, ValueError, OverflowError) as exc:
            LOGGER.error(exc.__str__())
            raise Unauthorized()

        if not isinstance(payload, dict):
            LOGGER.error("Invalid JWK payload")
            raise Unauthorized()

        mapping = self.token_config.claims or ClaimMapping()
        return self._build_user(payload, mapping)

    def _get_jwks_key(self, kid: str, alg: str) -> Any:
        with self._jwks_lock:
            now = time.monotonic()
            jwks_cache_age = now - self._jwks_fetched_at
            should_refresh_jwks = jwks_cache_age >= self.token_config.jwks_cache_ttl
            cache_expired = not self._jwks or should_refresh_jwks

            if cache_expired:
                self._refresh_jwks()

            cache_key = (kid, alg)
            cached = self._resolved_keys.get(cache_key)

            if cached is not None:
                self._resolved_keys.move_to_end(cache_key)
                return cached

            matching_kid = any(item.get("kid") == kid for item in self._jwks)

            if not matching_kid:
                # Rate-limit early refreshes while allowing for signing key rotation.
                now = time.monotonic()

                if now - self._last_forced_refresh >= UNKNOWN_KID_REFRESH_INTERVAL:
                    self._last_forced_refresh = now
                    self._refresh_jwks()

            expected_type = "RSA" if alg.startswith("RS") else "EC"
            candidate = next(
                (
                    item
                    for item in self._jwks
                    if item["kid"] == kid and item["kty"] == expected_type and item["alg"] == alg
                ),
                None,
            )

            if candidate is None:
                LOGGER.error("JWT signing key validation failed")
                raise Unauthorized()

            try:
                resolved = jwk.construct(candidate, alg)
            except (JWKError, KeyError, TypeError, ValueError) as exc:
                LOGGER.error(exc.__str__())
                raise Unauthorized()

            self._resolved_keys[cache_key] = resolved
            self._resolved_keys.move_to_end(cache_key)

            while len(self._resolved_keys) > MAX_RESOLVED_KEYS:
                self._resolved_keys.popitem(last=False)

            return resolved

    def _refresh_jwks(self) -> None:
        self._validate_jwks_url()
        content = bytearray()

        try:
            with self._http.get(
                self.token_config.jwks_url,
                headers=self.headers,
                timeout=self.timeout,
                allow_redirects=False,
                stream=True,
            ) as response:
                response.raise_for_status()

                for chunk in response.iter_content(chunk_size=8192):
                    content.extend(chunk)
                    if len(content) > MAX_JWKS_SIZE:
                        LOGGER.error("JWKS response exceeds size limit")
                        raise ServiceUnavailable()
        except requests.RequestException as exc:
            LOGGER.error(exc.__str__())
            raise ServiceUnavailable()

        try:
            document = json.loads(content)
        except (ValueError, RecursionError) as exc:
            LOGGER.error(exc.__str__())
            raise ServiceUnavailable()

        keys = document.get("keys") if isinstance(document, dict) else None

        if not isinstance(keys, list) or not keys or len(keys) > MAX_JWKS_KEYS:
            LOGGER.error("Invalid JWKS response")
            raise ServiceUnavailable()

        validated_keys = []
        seen_kids = set()

        for item in keys:
            if not isinstance(item, dict):
                LOGGER.error("Invalid JWKS response")
                raise ServiceUnavailable()

            kid = item.get("kid")
            kty = item.get("kty")
            alg = item.get("alg")
            use = item.get("use", "sig")
            key_ops = item.get("key_ops", ["verify"])

            if (
                not isinstance(kid, str)
                or not kid
                or len(kid) > 256
                or kid in seen_kids
                or kty not in ("RSA", "EC")
                or use != "sig"
                or not isinstance(key_ops, list)
                or "verify" not in key_ops
            ):
                LOGGER.error("Invalid JWKS response")
                raise ServiceUnavailable()

            if not isinstance(alg, str) or alg not in SUPPORTED_ALGORITHMS:
                continue

            if JWK_PRIVATE_PARAMS.intersection(item):
                LOGGER.error("Invalid JWKS key")
                raise ServiceUnavailable()

            seen_kids.add(kid)
            validated_keys.append(item)

        if not validated_keys:
            LOGGER.error("No usable JWKS keys")
            raise ServiceUnavailable()

        # Replace the cache only after validation succeeds. Resolved keys may be stale.
        self._jwks = validated_keys
        self._resolved_keys.clear()
        self._jwks_fetched_at = time.monotonic()

    def _authorize_endpoint(self, user: User, request: Request) -> None:
        method = request.method.upper()
        route = request.scope.get("route")
        # Included routers can add prefixes that are absent from the original route.
        effective_route = request.scope.get("fastapi", {}).get("effective_route_context")

        if effective_route is not None and effective_route.original_route is route:
            route = effective_route

        route_path = getattr(route, "path", None)

        if route_path is not None:
            endpoint = self._endpoints.get((method, route_path))
            permission = endpoint[0] if endpoint is not None else None
        else:
            # Without route metadata, overlapping patterns cannot identify a permission.
            request_path = request.url.path
            matches = [
                name
                for (endpoint_method, _), (name, (pattern, _)) in self._endpoints.items()
                if method == endpoint_method and pattern.fullmatch(request_path)
            ]
            permission = matches[0] if len(matches) == 1 else None

        if permission is None or permission not in user.permissions:
            LOGGER.error("Insufficient permission")
            raise Forbidden()

        user.requested = permission

    @staticmethod
    def _build_user(payload: Mapping[str, Any], claims: ClaimMapping) -> User:
        uid = claim(payload, claims.uid)
        username = claim(payload, claims.username)
        permissions = claim(payload, claims.permissions)
        wallet_balance = claim(payload, claims.wallet_balance)

        if username is None:
            username = str(uid)

        if permissions is None:
            permissions = []
        elif isinstance(permissions, str):
            permissions = permissions.split()

        if wallet_balance is None:
            wallet_balance = 0

        return User(
            uid=uid,
            username=username,
            permissions=permissions,
            wallet_balance=wallet_balance,
            token_exp=payload.get("exp"),
        )

    def _validate_jwks_url(self) -> None:
        try:
            parsed = urlsplit(self.token_config.jwks_url)
        except ValueError as exc:
            LOGGER.error("Invalid JWKS URL: %s", exc)
            raise ServiceUnavailable() from exc

        if (
            parsed.scheme not in {"https", "http"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            LOGGER.error("Invalid JWKS URL")
            raise ServiceUnavailable()

        if parsed.scheme != "https" and not self.allow_insecure_jwks:
            LOGGER.error("JWKS must use HTTPS")
            raise ServiceUnavailable()

        if self.jwks_allowed_hosts is not None:
            if parsed.hostname.lower() not in self.jwks_allowed_hosts:
                LOGGER.error("JWKS hostname is not allowed")
                raise ServiceUnavailable()

    def _validate_user(self, user: User) -> User:
        """Validate identity fields and return a copy for request-specific changes."""

        if not isinstance(user, User) or type(user.uid) not in (str, int):
            LOGGER.error("UID must be a str or int")
            raise Unauthorized("Invalid UID type")

        if isinstance(user.uid, str) and (not user.uid.strip() or len(user.uid) > MAX_USER_ID_LENGTH):
            LOGGER.error("UID is empty or exceeds maximum length")
            raise Unauthorized("Invalid UID value")

        if not isinstance(user.username, str):
            LOGGER.error("Username must be a str")
            raise Unauthorized("Invalid username type")

        username = user.username.strip()

        if not username or len(user.username) > MAX_USERNAME_LENGTH:
            LOGGER.error("Username is empty or exceeds maximum length")
            raise Unauthorized("Invalid username value")

        if not valid_permissions(user.permissions):
            LOGGER.error("Invalid permissions")
            raise Unauthorized("Invalid permissions")

        if not finite_number(user.wallet_balance):
            LOGGER.error("Wallet balance must be int or float")
            raise Unauthorized("Invalid wallet balance type")

        expiration = user.token_exp
        require_exp = self.token_config is None or self.token_config.require_exp
        invalid_expiration = require_exp if expiration is None else not finite_number(expiration) or expiration < 1

        if invalid_expiration:
            LOGGER.error("Invalid token expiration")
            raise Unauthorized("Invalid token expiration")

        return User(
            uid=user.uid,
            username=username,
            permissions=list(user.permissions),
            requested=None,
            wallet_balance=user.wallet_balance,
            insert_log=user.insert_log,
            token_exp=int(expiration) if expiration is not None else None,
        )

    @staticmethod
    def _wallet_balance_check(user: User) -> None:
        if user.wallet_balance <= 0:
            raise PaymentRequired()

    def _log_event(self, user: User, request: Request) -> None:
        now = datetime.now(timezone.utc)
        event = {
            "service": self.service_name,
            "event_id": uuid.uuid4().hex,
            "user_id": user.uid,
            "permission": user.requested,
            "method": request.method,
            "path": request.url.path,
            "date": now.isoformat(),
            "timestamp": int(now.timestamp()),
        }

        try:
            if self.event_sink is not None:
                self.event_sink(event)
            elif self._redis is not None:
                self._redis.set(
                    name=event["event_id"],
                    value=json.dumps(event, separators=(",", ":")),
                    ex=AUDIT_EVENT_TTL,
                )
        except Exception as exc:
            LOGGER.error(exc.__str__())
