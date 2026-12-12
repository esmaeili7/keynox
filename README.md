# Keynox

Keynox adds JWT authentication and route-level permissions to FastAPI. It verifies
bearer tokens using a JWKS endpoint and can check wallet balances and record access events.

## Installation

Keynox requires Python 3.11 or newer. From a checkout of this repository, run:

```bash
python -m pip install .
```

or

```bash
pip install keynox
```
## Protect a FastAPI route

Save this example as `app.py`. Set the JWKS URL, allowed host, issuer, and audience
to match your identity provider. The access token must carry the
`items:read` permission.

```python
from fastapi import FastAPI

from keynox.auth import Security, User
from keynox.conf import APIEndpoint, RedisConfig, Settings, TokenConfig

app = FastAPI()

security = Security(
    Settings(
        service_name="items-api",
        token_config=TokenConfig(
            jwks_url="https://auth.example.com/.well-known/jwks.json",
            decode_algorithms=["RS256"],
            decode_audience="items-api",
            decode_issuer="https://auth.example.com/",
        ),
        api_endpoint_list=[
            APIEndpoint(name="items:read", method="GET", route="/items/{item_id:int}"),
        ],
        redis_config=RedisConfig(),
    ),
    insert_log=False,
    jwks_allowed_hosts={"auth.example.com"},
)


@app.get("/items/{item_id:int}")
async def read_item(item_id: int, user: User = security.access_control()):
    return {"item_id": item_id, "user_id": user.uid}
```

Install an ASGI server for the example and start the app:

```bash
python -m pip install uvicorn
python -m uvicorn app:app
```

With a valid access token in the `ACCESS_TOKEN` environment variable, call the route:

```bash
curl -H "Authorization: Bearer ${ACCESS_TOKEN}" http://127.0.0.1:8000/items/42
```

## Configuration

- **Route permissions** are matched by HTTP method and the registered route
  template. Include router prefixes and parameter converters such as `:int`
  in the configured route.
- **JWT claims** default to `sub`, `preferred_username`, `permissions`, and
  `wallet_info.amount`. Pass `ClaimMapping` as `TokenConfig.claims` to map other
  claim names. Permissions can be a list of strings or a space-separated string.
  Expiration is required by default.
- **Wallet enforcement** is enabled with `Settings(enforce_wallet=True, ...)`.
  The balance must be positive.
- **Audit logging** writes allowed access events to the configured Redis
  instance by default. Pass `event_sink` to supply a callback or
  `insert_log=False` to disable logging, as in the example.

| HTTP status | Meaning |
| --- | --- |
| `401` | Bearer token is missing or credentials are invalid |
| `402` | Wallet enforcement is enabled and funds are insufficient |
| `403` | The request has no configured permission or the user lacks it |
| `503` | The JWKS endpoint or its response is unavailable |

## Development

```bash
python -m pip install -e '.[test]'
python -m unittest discover -v
```

`pyproject.toml` declares the package dependencies. For a development environment
using the repository's pinned dependency versions, install with
`python -m pip install -c requirements.txt -e '.[test]'`.

To build a wheel and source distribution, run:

```bash
python -m pip install build
python -m build
```
