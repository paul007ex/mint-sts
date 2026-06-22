# Mint STS Python Package

This directory contains the Python packaging lane for Mint Secure Token Service
(STS). The package name target is `mint-sts`; the import name is `mint_sts`.

The Python package is a client SDK for applications that call a running Rust
Mint STS service. The Rust service remains the token-exchange engine, signing
boundary, replay/revocation authority, DPoP validator, and policy evaluator.
Python callers submit RFC 8693 form fields to `POST /token` and receive the
STS response as typed Python objects.

## Current Status

The package exposes a thin HTTP client SDK for a running Rust Mint STS service.
Rust owns token exchange, signing, verification, replay, revocation, DPoP
validation, and policy enforcement. Python owns request construction, typed
responses, and caller ergonomics over HTTP.

Editable local development:

```bash
python -m venv .venv-mint-sts
. .venv-mint-sts/bin/activate
python -m pip install --upgrade pip
python -m pip install maturin pytest
maturin develop
python -c "import mint_sts; print(mint_sts.__version__)"
pytest python/tests
```

Clean local wheel install:

```bash
. .venv-mint-sts/bin/activate
maturin build --out dist

cd /tmp
python3 -m venv /tmp/mint-sts-wheel-venv
. /tmp/mint-sts-wheel-venv/bin/activate
python -m pip install --upgrade pip
python -m pip install /path/to/mint-sts/dist/mint_sts-0.1.0-*.whl pytest
python -c "import mint_sts; print(mint_sts.__version__)"
python -m pytest -q --import-mode=importlib /path/to/mint-sts/python/tests
```

Single-command local package proof:

```bash
python3 scripts/check_python_package.py
```

The script builds a local wheel, checks the package metadata rendering, verifies
that typed package files are present in the wheel, installs the wheel into a
fresh virtual environment from outside the source tree, and runs the Python
client tests against the installed package.

Optional live SDK proof against a running Rust STS:

```bash
export MINT_STS_LIVE_TOKEN_ENDPOINT="http://127.0.0.1:8888/token"
export MINT_STS_LIVE_SUBJECT_TOKEN_FILE="/path/to/real-subject-token.txt"
export MINT_STS_LIVE_ACTOR_TOKEN_FILE="/path/to/real-actor-token.txt"
export MINT_STS_LIVE_ACTOR_TOKEN_TYPE="urn:ietf:params:oauth:token-type:jwt"
export MINT_STS_LIVE_AUDIENCE="api://orders"
export MINT_STS_LIVE_SCOPE="orders.read"

python -m pytest -q python/tests/test_live_sdk.py
```

The live proof is skipped unless the endpoint and real token files are
explicitly provided. The test also accepts `MINT_STS_LIVE_CLIENT_ASSERTION_FILE`
and `MINT_STS_LIVE_DPOP_PROOF_FILE` when those paths are required. Do not use
synthetic issuers or generated subject tokens for release evidence. The
end-to-end Okta, Python SDK, Mint STS, and DPoP evidence map is documented in
[`docs/conformance/live-okta-obo-lab.md`](../docs/conformance/live-okta-obo-lab.md#real-python-dpop-swimlane).

## Client Quickstart

Start or point at a running Rust Mint STS service first. The Python package is
only the HTTP caller:

```bash
mint-sts-cli serve
```

Keep live inputs in local files:

```bash
export MINT_STS_TOKEN_ENDPOINT="http://127.0.0.1:8888/token"
export MINT_STS_SUBJECT_TOKEN_FILE="$PWD/.secrets/okta-subject.jwt"
export MINT_STS_ACTOR_TOKEN_FILE="$PWD/.secrets/actor.jwt"
export MINT_STS_ACTOR_TOKEN_TYPE="urn:ietf:params:oauth:token-type:jwt"
export MINT_STS_CLIENT_ASSERTION_FILE="$PWD/.secrets/client-assertion.jwt"
export MINT_STS_CLIENT_ASSERTION_TYPE="urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
export MINT_STS_AUDIENCE="api://orders"
export MINT_STS_SCOPE="orders.read"

python examples/python/token_exchange.py
```

`actor_token` is delegation context for the OBO path. It is separate from OAuth
client authentication. The generic `exchange_token` API follows the RFC form:
when `actor_token` is supplied, `actor_token_type` must also be supplied. The
current OBO actor assertion path uses `JWT_TOKEN_TYPE`
(`urn:ietf:params:oauth:token-type:jwt`).

For DPoP-bound token exchange, add a proof generated for the exact token
endpoint. When the requested target has `require_dpop=true`, this proof is
required and the Rust STS rejects the exchange without it:

```bash
export MINT_STS_DPOP_PROOF_FILE="$PWD/.secrets/dpop-proof.jwt"
```

The example prints only safe evidence:

```text
mint_sts_exchange=pass
token_type=DPoP
issued_token_type=urn:ietf:params:oauth:token-type:access_token
expires_in=300
scope=orders.read
access_token_sha256_16=0123456789abcdef
jwt_alg=RS256
jwt_typ=at+jwt
iss=http://127.0.0.1:8888
aud="api://orders"
scope_claim=orders.read
subject_sha256_16=0123456789abcdef
act_sub=chat-mcp
client_id=chat-mcp
cnf_jkt_present=true
```

OAuth failures are exposed as typed exceptions and the example prints only the
safe OAuth error class:

```text
mint_sts_exchange=fail error_type=InvalidScope oauth_error=invalid_scope status_code=400
```

The client maps `invalid_client`, `invalid_request`, `invalid_target`,
`invalid_scope`, `server_error`, and `temporarily_unavailable` to typed
exceptions. Unknown OAuth error strings remain `OAuthTokenExchangeError`.

Token exchange is an HTTP call to the Rust service:

```python
from mint_sts import JWT_TOKEN_TYPE, MintStsClient

client = MintStsClient(token_endpoint="https://sts.example.com/token", timeout=10)
response = client.exchange_token(
    subject_token=subject_token,
    actor_token=actor_token,
    actor_token_type=JWT_TOKEN_TYPE,
    audience="api://orders",
    scope="orders.read",
)
print(
    {
        "token_type": response.token_type,
        "issued_token_type": response.issued_token_type,
        "expires_in": response.expires_in,
        "scope": response.scope,
    }
)
```

The client can send the RFC 8693 request fields exposed by the Rust service:

```python
from mint_sts import ACCESS_TOKEN_TYPE, JWT_TOKEN_TYPE

response = client.exchange_token(
    subject_token=subject_token,
    subject_token_type=ACCESS_TOKEN_TYPE,
    actor_token=actor_token,
    actor_token_type=JWT_TOKEN_TYPE,
    client_assertion=client_assertion,
    client_assertion_type="urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    dpop_proof=dpop_proof,
    audience="api://orders",
    scope="orders.read",
    requested_token_type=ACCESS_TOKEN_TYPE,
)
```

Use either `audience` or `resource` for target selection unless the specific
test is intentionally proving the mismatch rejection path. Mint STS issues
access tokens for the current profile, so `requested_token_type` should be
`ACCESS_TOKEN_TYPE` when it is supplied.

The SDK validates paired RFC fields before making the HTTP call:

| Field | Pairing rule |
| --- | --- |
| `actor_token` | Must be paired with `actor_token_type`; use `JWT_TOKEN_TYPE` for the current OBO actor assertion path. |
| `client_assertion` | Must be paired with `client_assertion_type`; this authenticates the caller and is not the delegation actor. |

DPoP handling is deliberately narrow in Python: the SDK forwards a caller-owned
`DPoP` proof header. Proof creation, proof validation, replay checks, and
`cnf.jkt` binding remain owned by the caller and the Rust STS service. Target
policy can require that a caller supplies DPoP for selected audiences.

Runnable example:

```bash
python examples/python/token_exchange.py
```

See `examples/python/README.md` for required environment variables. The example
prints only redacted evidence and never prints raw tokens, client assertions,
DPoP proofs, private keys, or JTI values.

## Publication

Do not publish this package to PyPI or TestPyPI from this implementation pass.
Public index publication is a later release decision after local wheel build,
clean install, import, and smoke tests pass.

## Design Rules

- Rust remains the STS service and security boundary.
- Python must not reimplement token exchange, signing, verification, replay,
  DPoP, or policy.
- Python must not shell out to `cargo`, `mint-sts-cli`, or a local HTTP server
  for core library behavior.
- All endpoint, issuer, audience, token, and client-auth values must be explicit.
- Platform support is claimed only after wheel build and clean install proof.
