# RFC 8693 Tester Quick Start

Use this guide to run a redacted curl pass against Mint Secure Token Service
(STS) and map the result back to `rfc8693-token-exchange-matrix.csv`.

This is a tester workflow for the supported Mint STS RFC 8693 profile:
access-token-to-access-token exchange, target downscoping, request-selected or
target-required DPoP sender constraint, delegation through `actor_token`, and
private-key JWT client authentication when configured.

## Contents

1. [Prerequisites](#prerequisites)
2. [Start The STS](#start-the-sts)
3. [Set Variables](#set-variables)
4. [Positive Delegation Exchange](#positive-delegation-exchange)
5. [Negative RFC 8693 Checks](#negative-rfc-8693-checks)
6. [DPoP-Bound And DPoP-Required Exchange](#dpop-bound-and-dpop-required-exchange)
7. [Evidence Rules](#evidence-rules)
8. [Troubleshooting](#troubleshooting)

## Prerequisites

You need:

- `curl` and `jq`.
- A running Mint STS configured with real issuer, signing key, actor/client
  trust anchors, and target policy.
- A fresh subject access token from the configured issuer, such as Okta.
- A trusted actor JWT when testing delegation.
- A client assertion JWT when the STS client-auth policy requires
  private-key JWT.

For Okta-backed OBO evidence, first confirm the tenant-to-Mint STS mapping in
[`live-okta-obo-lab.md`](live-okta-obo-lab.md#okta-tenant-prerequisites):
issuer, subject-token audience, issuer JWKS, upstream scopes, actor/client
identity, target policy, and `require_dpop` policy must all match the deployment
under test.

Keep raw tokens in local files and do not commit them:

```bash
mkdir -p .local/evidence .local/tokens
chmod 700 .local .local/evidence .local/tokens
```

For release-readiness evidence, live tenant tests must use real configured
issuer values and fresh tokens. Deterministic fixtures are valid for parser,
policy, and negative-path contract tests only.

## Start The STS

Use the installed CLI when testing an archive or packaged binary:

```bash
mint-sts-cli serve
```

From a source checkout, use Cargo:

```bash
cd "$(git rev-parse --show-toplevel)"
cargo run -p mint-sts-cli -- serve
```

In another terminal, verify the public endpoints:

```bash
export STS_BASE_URL="http://127.0.0.1:8888"
curl -fsS "$STS_BASE_URL/.well-known/oauth-authorization-server" | jq .
curl -fsS "$STS_BASE_URL/jwks" | jq '.keys[] | {kid, kty, alg}'
```

## Set Variables

Use exact values from the deployment under test:

```bash
export STS_TOKEN_ENDPOINT="$STS_BASE_URL/token"
export STS_INTROSPECT_ENDPOINT="$STS_BASE_URL/introspect"
export STS_REVOKE_ENDPOINT="$STS_BASE_URL/revoke"
export TARGET_AUDIENCE="api://orders"
export REQUESTED_SCOPE="orders.read"
```

Store credentials in files:

```bash
export SUBJECT_TOKEN_FILE=".local/tokens/subject-access-token.jwt"
export ACTOR_TOKEN_FILE=".local/tokens/actor-token.jwt"
export CLIENT_ASSERTION_FILE=".local/tokens/client-assertion.jwt"
```

Each file-backed compact JWT must contain one token. The checked-in live harness
normalizes surrounding whitespace into private temporary files before submission
and rejects embedded whitespace. If you run the manual curl commands directly,
make sure `sub_tok_hash` in the actor token was computed over the exact compact
subject-token bytes sent in `subject_token@$SUBJECT_TOKEN_FILE`.

The positive delegation path uses:

- `subject_token`: the user or workload token accepted by the configured IdP.
- `subject_token_type`: `urn:ietf:params:oauth:token-type:access_token`.
- `actor_token`: a JWT naming the delegation actor.
- `actor_token_type`: `urn:ietf:params:oauth:token-type:jwt`.
- `audience` or `resource`: the downstream target.
- `scope`: the narrowed downstream scope.
- `client_assertion`: only when authenticating the OAuth client caller.

Do not put the actor JWT into `client_assertion`. The actor token creates
`act.sub`; the client assertion authenticates the token-endpoint caller.

## Positive Delegation Exchange

RFC mapping:

- RFC 8693 Section 2.1: token exchange request parameters.
- RFC 8693 Section 2.2.1: successful response.
- RFC 8693 Section 4.1: `act` claim for delegation.

```bash
curl -fsS -X POST "$STS_TOKEN_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token@$SUBJECT_TOKEN_FILE" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "requested_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "audience=$TARGET_AUDIENCE" \
  --data-urlencode "scope=$REQUESTED_SCOPE" \
  --data-urlencode "actor_token@$ACTOR_TOKEN_FILE" \
  --data-urlencode "actor_token_type=urn:ietf:params:oauth:token-type:jwt" \
  --data-urlencode "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
  --data-urlencode "client_assertion@$CLIENT_ASSERTION_FILE" \
  > .local/tokens/token-response.raw.json

jq '{issued_token_type, token_type, expires_in, scope, signing_alg_selected, pqc_fallback}' \
  .local/tokens/token-response.raw.json \
  | tee .local/evidence/token-response.summary.json
```

If the deployment allows actor-token-only delegation, omit the two
`client_assertion*` form fields. Do not omit them when policy requires
private-key JWT.

Decode claims for evidence without storing the raw minted token:

```bash
jq -r '.access_token' .local/tokens/token-response.raw.json > .local/tokens/sts-access-token.jwt
python3 - <<'PY'
import base64, hashlib, json, pathlib

token = pathlib.Path(".local/tokens/sts-access-token.jwt").read_text().strip()
header_b64, payload_b64, _ = token.split(".", 2)

def decode(segment: str) -> dict:
    segment += "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment))

header = decode(header_b64)
payload = decode(payload_b64)
summary = {
    "token_sha256_prefix": hashlib.sha256(token.encode()).hexdigest()[:16],
    "alg": header.get("alg"),
    "typ": header.get("typ"),
    "iss": payload.get("iss"),
    "sub_sha256_prefix": hashlib.sha256(str(payload.get("sub", "")).encode()).hexdigest()[:16],
    "aud": payload.get("aud"),
    "scope": payload.get("scope"),
    "act_sub": (payload.get("act") or {}).get("sub"),
    "client_id": payload.get("client_id"),
    "cnf_present": "cnf" in payload,
}
print(json.dumps(summary, indent=2))
PY
```

Expected result:

- HTTP 200.
- `issued_token_type` is `urn:ietf:params:oauth:token-type:access_token`.
- `sub` is preserved from the subject token.
- `act.sub` names the actor for delegation.
- `aud` equals the requested target selected by policy.
- `scope` is narrowed to the permitted downstream scope.

## Negative RFC 8693 Checks

Each negative command should return an OAuth JSON error. Record status, error
code, redacted body, and the matrix row being tested.

### Missing Subject Token

RFC mapping: RFC 8693 Section 2.1 required `subject_token`.

```bash
curl -i -sS -X POST "$STS_TOKEN_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "audience=$TARGET_AUDIENCE" \
  --data-urlencode "scope=$REQUESTED_SCOPE"
```

Expected: HTTP 400 with `{"error":"invalid_request", ...}`.

### Unsupported Grant Type

RFC mapping: OAuth token endpoint error handling for unsupported grant types.

```bash
curl -i -sS -X POST "$STS_TOKEN_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=client_credentials" \
  --data-urlencode "subject_token@$SUBJECT_TOKEN_FILE" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token"
```

Expected: HTTP 400 with `{"error":"unsupported_grant_type", ...}`.

### Actor Token Without Actor Token Type

RFC mapping: RFC 8693 Section 2.1 actor token parameters.

```bash
curl -i -sS -X POST "$STS_TOKEN_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token@$SUBJECT_TOKEN_FILE" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "audience=$TARGET_AUDIENCE" \
  --data-urlencode "scope=$REQUESTED_SCOPE" \
  --data-urlencode "actor_token@$ACTOR_TOKEN_FILE"
```

Expected: HTTP 400 with `{"error":"invalid_request", ...}`.

### Unknown Target

RFC mapping: RFC 8693 Section 2.2.2 `invalid_target`.

```bash
curl -i -sS -X POST "$STS_TOKEN_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token@$SUBJECT_TOKEN_FILE" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "audience=api://unknown-target" \
  --data-urlencode "scope=$REQUESTED_SCOPE" \
  --data-urlencode "actor_token@$ACTOR_TOKEN_FILE" \
  --data-urlencode "actor_token_type=urn:ietf:params:oauth:token-type:jwt"
```

Expected: HTTP 400 with `{"error":"invalid_target", ...}`.

### Invalid Scope

RFC mapping: RFC 8693 Section 2.2.2 `invalid_scope`.

```bash
curl -i -sS -X POST "$STS_TOKEN_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token@$SUBJECT_TOKEN_FILE" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "audience=$TARGET_AUDIENCE" \
  --data-urlencode "scope=not.allowed" \
  --data-urlencode "actor_token@$ACTOR_TOKEN_FILE" \
  --data-urlencode "actor_token_type=urn:ietf:params:oauth:token-type:jwt"
```

Expected: HTTP 400 with `{"error":"invalid_scope", ...}`.

## DPoP-Bound And DPoP-Required Exchange

DPoP is RFC 9449, not RFC 8693, but Mint STS supports token-endpoint DPoP proof
validation and minted-token `cnf.jkt` binding. DPoP support is always available
on `/token`; the individual request selects Bearer or DPoP behavior. Without a
`DPoP` header, Mint STS returns `token_type=Bearer` and omits `cnf`. With a
valid `DPoP` header, Mint STS returns `token_type=DPoP` and includes `cnf.jkt`.
When a target policy entry sets `require_dpop=true`, the same request without a
`DPoP` header fails closed with `invalid_dpop_proof`.

The CLI can generate a DPoP key and submit a proof for the same token exchange:

```bash
mint-sts-cli dpop key generate --out .local/tokens/dpop-holder-private-jwk.json

mint-sts-cli exchange \
  --sts-url "$STS_BASE_URL" \
  --subject-token-file "$SUBJECT_TOKEN_FILE" \
  --actor-token-file "$ACTOR_TOKEN_FILE" \
  --audience "$TARGET_AUDIENCE" \
  --scope "$REQUESTED_SCOPE" \
  --dpop-key-file .local/tokens/dpop-holder-private-jwk.json \
  --jwks-url "$STS_BASE_URL/jwks"
```

Expected decoded minted token behavior:

- `token_type` is `DPoP`.
- `cnf.jkt` is present.
- Replay of the same proof `jti` fails closed.

## Evidence Rules

Create a local evidence file under `.local/evidence/`. Do not commit it unless
the release owner explicitly asks for a redacted artifact.

For each command, record:

- git commit SHA;
- matrix row or RFC section;
- command purpose, not raw tokens;
- HTTP status;
- redacted JSON response;
- decoded non-secret claims for minted tokens;
- PASS/FAIL and reason.

Never record raw bearer tokens, subject tokens, actor assertions, client
assertions, private keys, Authorization headers, DPoP proofs, raw JWTs, raw
`jti` values, or Redis credentials.

For release evidence, pass the redacted file to:

```bash
python3 scripts/release_readiness_gate.py --mode release \
  --real-tenant-evidence .local/evidence/real-tenant-sts.md
```

## Troubleshooting

| Problem | Likely cause | Action |
| --- | --- | --- |
| `curl: (7) Failed to connect` | STS is not running or uses a different bind address. | Check `STS_HTTP_ADDR`, `/livez`, and the server terminal. |
| Positive exchange returns `invalid_request` | Subject token is expired, malformed, wrong audience, or wrong signing alg. | Reauthenticate and check `IDP_ISSUER`, `EXPECTED_SUBJECT_AUD`, and `STS_SUBJECT_TOKEN_SIGNING_ALGS`. |
| Positive exchange returns `invalid_client` | Client assertion is missing, expired, wrong audience, wrong issuer, replayed, or signed by the wrong key. | Regenerate the assertion and verify `CLIENT_JWKS_FILE`. |
| Positive exchange returns `invalid_target` | Target policy does not allow the requested audience/resource or actor/client binding. | Check target policy and actor/client allowlists. |
| Positive exchange returns `invalid_scope` | Requested scope is outside target or subject scope policy. | Request a narrower configured scope. |
| DPoP exchange returns `invalid_dpop_proof` | Proof method, URI, signature, `iat`, `jti`, or key binding is wrong. | Generate a fresh proof for the exact token endpoint URL. |
