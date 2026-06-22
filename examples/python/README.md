# Python SDK Token Exchange Example

This example calls a running Rust Mint STS `/token` endpoint through the
`mint-sts` Python package. It is a client example only; Python does not run an
STS service, sign tokens, verify tokens, maintain replay state, or validate DPoP
proofs locally.

Build and install the local wheel:

```bash
python3 scripts/check_python_package.py --keep-workdir
python3 -m venv /tmp/mint-sts-example-venv
. /tmp/mint-sts-example-venv/bin/activate
python -m pip install /tmp/mint-sts-python-package-*/dist/mint_sts-*.whl
```

Run against a live Rust STS service:

```bash
export MINT_STS_TOKEN_ENDPOINT="http://127.0.0.1:8888/token"
export MINT_STS_SUBJECT_TOKEN_FILE="/path/to/real-subject-token.txt"
export MINT_STS_ACTOR_TOKEN_FILE="/path/to/real-actor-token.txt"
export MINT_STS_ACTOR_TOKEN_TYPE="urn:ietf:params:oauth:token-type:jwt"
export MINT_STS_AUDIENCE="api://orders"
export MINT_STS_SCOPE="orders.read"

python examples/python/token_exchange.py
```

Optional RFC 8693 and DPoP inputs:

```bash
export MINT_STS_RESOURCE="https://api.example.com/orders"
export MINT_STS_REQUESTED_TOKEN_TYPE="urn:ietf:params:oauth:token-type:access_token"
export MINT_STS_DPOP_PROOF_FILE="/path/to/dpop-proof.jwt"
export MINT_STS_CLIENT_ASSERTION_FILE="/path/to/client-assertion.jwt"
export MINT_STS_CLIENT_ASSERTION_TYPE="urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
```

Use either `MINT_STS_AUDIENCE` or `MINT_STS_RESOURCE` for the normal positive
path unless the test is intentionally proving audience/resource mismatch
rejection. The current Mint STS profile issues access tokens, so
`MINT_STS_REQUESTED_TOKEN_TYPE` should be the access-token type when supplied.

The example prints only redacted evidence:

```text
mint_sts_exchange=pass
token_type=Bearer
issued_token_type=urn:ietf:params:oauth:token-type:access_token
expires_in=300
scope=orders.read
access_token_sha256_16=0123456789abcdef
```
