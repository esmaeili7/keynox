import base64
import json
import time
import unittest
from unittest.mock import Mock, patch

import requests
import rsa
from fastapi import Request
from fastapi.routing import APIRoute
from fastapi.security import HTTPAuthorizationCredentials
from jose import jwt

from keynox.auth import Security, User
from keynox.conf import (
    APIEndpoint,
    ClaimMapping,
    RedisConfig,
    Settings,
    TokenConfig,
)
from keynox.exc import (
    Forbidden,
    PaymentRequired,
    ServiceUnavailable,
    Unauthorized,
)


def settings(*, token_config=None, endpoints=None, enforce_wallet=False):
    return Settings(
        token_config=token_config or TokenConfig("https://example.invalid/jwks"),
        api_endpoint_list=endpoints or [APIEndpoint("read", "GET", "/items/{item_id}")],
        redis_config=RedisConfig(),
        service_name="test-service",
        enforce_wallet=enforce_wallet,
    )


def request_user(security, token="test-token", *, path="/items/7", route=None):
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "path": path,
            "headers": [],
            "route": route,
        }
    )
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token) if token is not None else None
    return security.access_control().dependency(request, credentials)


def jwks_response(chunks):
    response = requests.Response()
    response.status_code = 200
    response.iter_content = Mock()
    response.close = Mock()

    if isinstance(chunks, requests.RequestException):
        response.iter_content.side_effect = chunks
    else:
        response.iter_content.return_value = iter(chunks)

    session = Mock(spec=requests.Session)
    session.get.return_value = response
    return session, response


def jwk_integer(number):
    data = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        public, cls.signing_key = rsa.newkeys(1024)
        cls.jwks = json.dumps(
            {
                "keys": [
                    {
                        "kid": "test-key",
                        "kty": "RSA",
                        "alg": "RS256",
                        "n": jwk_integer(public.n),
                        "e": jwk_integer(public.e),
                    }
                ]
            }
        ).encode()

    def token(self, **claims):
        payload = {"sub": "u1", "iss": "pubkey", "aud": "endpoint", "permissions": "read"}
        return jwt.encode(
            payload | claims,
            self.signing_key.save_pkcs1(),
            algorithm="RS256",
            headers={"kid": "test-key"},
        )

    def test_signed_jwt_and_jwks_cache(self):
        session, response = jwks_response([self.jwks])
        security = Security(settings(), insert_log=False, http_session=session)
        token = self.token(exp=int(time.time()) + 600)

        for _ in range(2):
            user = request_user(security, token)
            self.assertEqual((user.uid, user.username, user.requested), ("u1", "u1", "read"))

        session.get.assert_called_once()
        response.close.assert_called_once()

    def test_expiration_configuration(self):
        session, _ = jwks_response([self.jwks])
        config = TokenConfig("https://example.invalid/jwks", require_exp=False)
        security = Security(settings(token_config=config), insert_log=False, http_session=session)
        self.assertIsNone(request_user(security, self.token()).token_exp)

        with self.assertRaises(Unauthorized):
            request_user(security, self.token(exp=int(time.time()) - 600))

        session, _ = jwks_response([self.jwks])
        security = Security(settings(), insert_log=False, http_session=session)

        with self.assertRaises(Unauthorized):
            request_user(security, self.token())

    def test_jwks_failures_close_response(self):
        failures = ([b"Invalid JSON"], requests.ConnectionError("Connection closed"))

        for chunks in failures:
            with self.subTest(chunks=chunks):
                session, response = jwks_response(chunks)
                security = Security(settings(), insert_log=False, http_session=session)

                with self.assertRaises(ServiceUnavailable):
                    request_user(security, self.token(exp=int(time.time()) + 600))

                response.close.assert_called_once()

    def test_custom_verifier_and_audit_destinations(self):
        identity = User(7, " Tester ", ["read"], token_exp=int(time.time()) + 600)
        events = []

        with patch("keynox.auth.redis.Redis") as redis_client:
            security = Security(
                settings(),
                token_verifier=lambda _: identity,
                event_sink=events.append,
            )
            user = request_user(security)
            self.assertEqual(
                (user.uid, user.username, user.requested),
                (7, "Tester", "read"),
            )
            self.assertIsNone(identity.requested)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["permission"], "read")
            redis_client.assert_not_called()

            security = Security(
                settings(),
                insert_log=False,
                token_verifier=lambda _: identity,
            )
            request_user(security)
            redis_client.assert_not_called()

            security = Security(settings(), token_verifier=lambda _: identity)
            request_user(security)
            redis_client.assert_called_once()
            redis_client.return_value.set.assert_called_once()

    def test_access_control_rejections(self):
        identity = User("u1", "Tester", ["read"], token_exp=int(time.time()) + 600)
        security = Security(
            settings(enforce_wallet=True),
            insert_log=False,
            token_verifier=lambda _: identity,
        )

        with self.assertRaises(Unauthorized):
            request_user(security, None)

        with self.assertRaises(PaymentRequired):
            request_user(security)

        identity.permissions = []

        with self.assertRaises(Forbidden):
            request_user(security)

        identity.permissions = None

        with self.assertRaises(Unauthorized):
            request_user(security)

    def test_route_converter_selects_its_own_permission(self):
        number_route = "/items/{item_id:int}"
        text_route = "/items/{item_id:str}"
        config = settings(
            endpoints=[
                APIEndpoint("number", "GET", number_route),
                APIEndpoint("text", "GET", text_route),
            ]
        )

        def endpoint(item_id):
            return item_id

        for route, path, permission in [
            (number_route, "/items/7", "number"),
            (text_route, "/items/name", "text"),
        ]:
            with self.subTest(route=route):
                security = Security(
                    config,
                    insert_log=False,
                    token_verifier=lambda _: User(
                        "u1",
                        "Tester",
                        [permission],
                        token_exp=int(time.time()) + 600,
                    ),
                )
                user = request_user(security, path=path, route=APIRoute(route, endpoint))
                self.assertEqual(user.requested, permission)

    def test_claim_mapping_normalizes_names(self):
        self.assertEqual(ClaimMapping(uid=" user.id ").uid, "user.id")
        with self.assertRaises(ValueError):
            ClaimMapping(uid=" ")
