# Live Okta OBO Lab

This lab records the supported live-tenant proof shape for Mint Secure Token
Service (STS): a real configured issuer such as Okta issues the upstream subject
access token, a trusted actor calls Mint STS with an RFC 8693 token-exchange
request, and the downstream resource server receives a scoped STS-issued access
token.

Do not paste raw bearer tokens, subject tokens, actor assertions, client
assertions, DPoP proofs, private keys, raw JWTs, or raw replay identifiers into
this file, logs, issue comments, or evidence artifacts.

## Contents

1. [Protocol Map](#protocol-map)
2. [Real Python DPoP Swimlane](#real-python-dpop-swimlane)
3. [Generate Fresh Lab Inputs](#generate-fresh-lab-inputs)
4. [Leg 1: User Authenticates To Okta](#leg-1-user-authenticates-to-okta)
5. [Leg 2: Actor Calls Mint STS](#leg-2-actor-calls-mint-sts)
6. [Leg 3: Introspect The Minted Token](#leg-3-introspect-the-minted-token)
7. [Leg 4: Revoke And Recheck](#leg-4-revoke-and-recheck)
8. [Leg 5: Negative Paths](#leg-5-negative-paths)
9. [Leg 6: Optional DPoP-Bound Exchange](#leg-6-optional-dpop-bound-exchange)
10. [Checked-In Harness](#checked-in-harness)
11. [Observed Redacted Evidence](#observed-redacted-evidence)
12. [Evidence Template](#evidence-template)

## Protocol Map

| Lab leg | Standard or contract | Mint STS behavior |
| --- | --- | --- |
| User authorization | OAuth 2.0 / OIDC issuer contract | Okta or another configured issuer authenticates the user and issues the subject access token. |
| Token exchange | RFC 8693 Section 2.1 | `POST /token` accepts the token-exchange grant for access-token-to-access-token exchange. |
| Client authentication | RFC 7523-style private-key JWT when enabled | `client_assertion` authenticates the token endpoint caller and is separate from delegation context. |
| Discovery | RFC 8414-style authorization-server metadata | Mint STS publishes metadata for the configured `OBO_STS_ISSUER`. |
| Introspection | RFC 7662-style online validation | `/introspect` returns active/inactive state for STS-issued access tokens. |
| Revocation | RFC 7009-style revocation | `/revoke` stores a bounded fingerprint so later introspection returns inactive. |
| DPoP | RFC 9449 | A valid token-endpoint DPoP proof can bind the minted access token with `cnf.jkt`. |

## Real Python DPoP Swimlane

The live Python proof uses the installed `mint-sts` wheel as the caller and the
Rust Mint STS service as the security boundary. The resource server is a logical
audience in this proof; a live resource-server call is separate integration
evidence.

```mermaid
sequenceDiagram
    autonumber
    participant OktaAS as Okta Authorization Server
    participant Py as Python SDK local process
    participant STSToken as Mint STS /token 127.0.0.1:8888
    participant STSJWKS as Mint STS /jwks 127.0.0.1:8888
    participant STSState as Mint STS replay and revocation state
    participant API as Resource audience api://chat-mcp

    OktaAS-->>Py: Real subject access token is acquired before this harness
    Note over OktaAS,Py: Harness consumes a subject-token file and does not drive upstream authorize or code exchange
    Py->>STSToken: POST /token RFC 8693 form
    Note over Py,STSToken: subject_token file, actor_token file, audience api://chat-mcp, scope chat.read
    Py->>STSToken: DPoP proof with htm POST and htu http://127.0.0.1:8888/token
    STSToken->>OktaAS: Load configured Okta issuer JWKS/trust material at bootstrap
    OktaAS-->>STSToken: Public issuer signing keys
    STSToken->>STSState: Record actor assertion and DPoP proof replay keys
    STSToken->>STSToken: Validate issuer, audience, actor, target, scope, signature, DPoP, replay
    STSToken-->>Py: STS access token token_type DPoP with cnf.jkt
    Py->>STSJWKS: GET /jwks
    STSJWKS-->>Py: Mint STS public signing keys
    Py-->>API: Authorization would target api://chat-mcp with scoped STS token
    Py->>STSToken: Replay same DPoP proof
    STSToken-->>Py: 400 invalid_dpop_proof
    Py->>STSToken: Send proof with wrong htu
    STSToken-->>Py: 400 invalid_dpop_proof
```

Concrete locations from the June 22, 2026 proof:

| Component | Location |
| --- | --- |
| Okta issuer | `https://trial-5395738.okta.com/oauth2/aus13u46is3QfakEx698` |
| Okta transport | HTTPS on port `443` |
| Python SDK | Installed wheel imported from `site-packages` |
| Mint STS | `http://127.0.0.1:8888` |
| Token endpoint | `http://127.0.0.1:8888/token` |
| JWKS endpoint | `http://127.0.0.1:8888/jwks` |
| Introspection endpoint | `http://127.0.0.1:8888/introspect` |
| Revocation endpoint | `http://127.0.0.1:8888/revoke` |
| Resource audience | `api://chat-mcp` |
| Requested scope | `chat.read` |

The positive and negative cases expected from this proof are:

| Case | Expected result |
| --- | --- |
| Bearer exchange | `200`, `token_type=Bearer`, `cnf.jkt` absent |
| DPoP exchange | `200`, `token_type=DPoP`, `cnf.jkt` present |
| Introspection before revoke | `200`, `active=true` |
| Revocation | `200` |
| Introspection after revoke | `200`, `active=false` |
| Actor assertion replay | `400 invalid_request` |
| DPoP proof replay | `400 invalid_dpop_proof` |
| DPoP wrong `htu` | `400 invalid_dpop_proof` |
| Invalid target audience | `400 invalid_target` |

Safe evidence for the Python SDK pass:

```text
mint_sts_version=0.1.0
python_live_sdk_dpop=1 passed
subject_token_sha256_prefix=077a6fd892a58b35
bearer_token_type=Bearer
bearer_claims.aud=api://chat-mcp
bearer_claims.scope=chat.read
bearer_claims.act.sub=chat-mcp
bearer_cnf_jkt_present=false
dpop_token_type=DPoP
dpop_claims.aud=api://chat-mcp
dpop_claims.scope=chat.read
dpop_claims.act.sub=chat-mcp
dpop_cnf_jkt_present=true
dpop_proof_replay_error=invalid_dpop_proof
dpop_htu_mismatch_error=invalid_dpop_proof
```

Never copy the raw subject token, actor assertion, client assertion, DPoP proof,
private key, compact JWT, raw `jti`, Authorization header, or replay identifier
into evidence.

## Generate Fresh Lab Inputs

Generate actor assertions, client assertions, and DPoP proofs immediately before
running the live harness. Stale inputs should be treated as failed evidence, not
as a reason to substitute synthetic tokens.

```bash
python3 scripts/generate_live_okta_inputs.py \
  --out-dir "$PWD/.secrets/live-okta-inputs" \
  --subject-token-file "$MINT_STS_LIVE_SUBJECT_TOKEN_FILE" \
  --actor-private-jwk "$PWD/.secrets/actor_private_key.json" \
  --actor-id "chat-mcp" \
  --client-id "chat-mcp" \
  --sts-issuer "http://127.0.0.1:8888" \
  --token-endpoint "http://127.0.0.1:8888/token"

. "$PWD/.secrets/live-okta-inputs/live-okta-inputs.env"
```

The helper writes `0600` files and prints only safe metadata and hash prefixes.
It does not create the Okta subject token; `--subject-token-file` must point at
a real authenticated subject access token from the configured issuer.

Fresh actor assertions use:

| Claim or header | Required value |
| --- | --- |
| `iss` / `sub` | Actor id, for example `chat-mcp`. |
| `aud` | Mint STS issuer, for example `http://127.0.0.1:8888`. |
| `kid` | Actor signing key id present in `ACTOR_JWKS_FILE`; default is `<actor-id>-key-1`. |
| `iat` / `nbf` / `exp` | Short lifetime; helper default is 300 seconds and max is 600 seconds. |
| `jti` | Fresh random value per assertion. |
| `sub_tok_hash` | `base64url(SHA-256(subject_token))` over the exact compact subject-token bytes submitted to STS. |

Fresh client assertions use:

| Assertion file | `aud` value |
| --- | --- |
| `client-token.jwt` and DPoP token-exchange client assertions | Exact token endpoint. |
| `client-introspect.jwt` | Exact introspection endpoint. |
| `client-revoke.jwt` | Exact revocation endpoint. |
| `client-introspect-after-revoke.jwt` | Exact introspection endpoint. |

Client assertion `iss` / `sub` must match the configured client id, and the
signing `kid` must be present in `CLIENT_JWKS_FILE`. Do not reuse a
`/introspect` audience assertion at `/token`; Mint STS rejects that as
`invalid_client`.

DPoP proof files use:

| Proof | Required shape |
| --- | --- |
| Positive proof | `typ=dpop+jwt`, `alg=ES256`, `htm=POST`, `htu=<exact token endpoint>`, fresh `iat`, fresh `jti`, public holder JWK. |
| Mismatch proof | Same shape, but intentionally wrong `htu` for the negative path. |

The generator self-test does not need tenant material:

```bash
python3 scripts/generate_live_okta_inputs.py --self-test
```

## Leg 1: User Authenticates To Okta

```mermaid
sequenceDiagram
    autonumber
    participant User as User
    participant Okta as Okta authorization server
    participant App as Upstream app or gateway

    User->>Okta: Authenticate and authorize app
    Okta-->>App: Subject access token
    App->>App: Store token in local 0600 file for the lab
```

The subject token must be fresh and must match the Mint STS runtime trust
configuration:

```bash
export OKTA_ISSUER="https://trial-5395738.okta.com/oauth2/default"
export EXPECTED_SUBJECT_AUD="api://default"
export MINT_STS_LIVE_SUBJECT_TOKEN_FILE="$PWD/.secrets/okta-subject.jwt"
```

Release evidence must use a real authenticated subject token. Deterministic
fixtures are valid for unit and contract tests only.

When using curl file fields such as
`--data-urlencode "subject_token@$MINT_STS_LIVE_SUBJECT_TOKEN_FILE"`, the file
must contain one compact token. The checked-in live harness copies compact
JWT/proof inputs into private normalized files before submission, strips
surrounding whitespace such as a final newline, rejects embedded whitespace, and
prints hashes from the exact submitted bytes.

## Leg 2: Actor Calls Mint STS

```mermaid
sequenceDiagram
    autonumber
    participant Gateway as Gateway or trusted actor
    participant STS as Mint STS
    participant IdP as Authorization Server / configured issuer

    Gateway->>STS: POST /token with subject_token and actor_token
    STS->>IdP: Load configured issuer JWKS/trust material at bootstrap
    IdP-->>STS: Public issuer signing keys
    STS->>STS: Validate issuer, audience, actor, client, target, scope, replay
    STS-->>Gateway: Scoped STS access token
```

The actor assertion represents delegation context. It is not the same thing as
OAuth client authentication. When actor subject binding is enabled, the actor
assertion includes:

```text
sub_tok_hash = base64url(SHA-256(exact_compact_subject_token_submitted_to_sts))
```

The request shape is:

```bash
export MINT_STS_LIVE_TOKEN_ENDPOINT="http://127.0.0.1:8888/token"
export MINT_STS_LIVE_AUDIENCE="api://orders"
export MINT_STS_LIVE_SCOPE="orders.read"
export MINT_STS_LIVE_ACTOR_TOKEN_FILE="$PWD/.secrets/actor.jwt"
export MINT_STS_LIVE_CLIENT_ASSERTION_FILE="$PWD/.secrets/client-assertion.jwt"

curl --fail-with-body -sS -X POST "$MINT_STS_LIVE_TOKEN_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token@$MINT_STS_LIVE_SUBJECT_TOKEN_FILE" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "actor_token@$MINT_STS_LIVE_ACTOR_TOKEN_FILE" \
  --data-urlencode "actor_token_type=urn:ietf:params:oauth:token-type:jwt" \
  --data-urlencode "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
  --data-urlencode "client_assertion@$MINT_STS_LIVE_CLIENT_ASSERTION_FILE" \
  --data-urlencode "requested_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "audience=$MINT_STS_LIVE_AUDIENCE" \
  --data-urlencode "scope=$MINT_STS_LIVE_SCOPE"
```

Expected redacted evidence:

```text
token_exchange_status=200
minted_token_sha256_prefix=<12-16 hex chars>
minted_claims.iss=<configured OBO_STS_ISSUER>
minted_claims.sub=<preserved subject summary or hash>
minted_claims.act.sub=<actor id>
minted_claims.aud=api://orders
minted_claims.scope=orders.read
```

## Leg 3: Introspect The Minted Token

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Caller
    participant STS as Mint STS

    Caller->>STS: POST /introspect with STS access token and client_assertion
    STS->>STS: Authenticate online client and record assertion replay key
    STS->>STS: Verify signature, expiry, revocation, and caller auth
    STS-->>Caller: active=true with token metadata
```

Use a fresh client assertion for the introspection caller when client
authentication is enabled:

```bash
export MINT_STS_LIVE_INTROSPECT_CLIENT_ASSERTION_FILE="$PWD/.secrets/client-introspect.jwt"
```

Expected evidence:

```text
introspection_before_revoke_status=200
introspection_before_revoke_active=true
```

## Leg 4: Revoke And Recheck

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Caller
    participant STS as Mint STS

    Caller->>STS: POST /revoke with STS access token and client_assertion
    STS->>STS: Authenticate online client and record assertion replay key
    STS->>STS: Store bounded revoked-token fingerprint
    Caller->>STS: POST /introspect with same STS token and fresh client_assertion
    STS-->>Caller: active=false
```

Expected evidence:

```text
revocation_status=200
introspection_after_revoke_status=200
introspection_after_revoke_active=false
```

## Leg 5: Negative Paths

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Caller
    participant STS as Mint STS

    Caller->>STS: Replay actor assertion
    STS-->>Caller: invalid_request
    Caller->>STS: Request disallowed audience or resource
    STS-->>Caller: invalid_target
```

Expected evidence:

```text
actor_assertion_replay_status=400
actor_assertion_replay_error=invalid_request
invalid_target_status=400
invalid_target_error=invalid_target
```

## Leg 6: Optional DPoP-Bound Exchange

```mermaid
sequenceDiagram
    autonumber
    participant Caller as DPoP holder
    participant STS as Mint STS

    Caller->>STS: POST /token with DPoP proof
    STS->>STS: Validate proof method, URI, time, jti replay, signature, and key
    STS-->>Caller: DPoP token with cnf.jkt
    Caller->>STS: Replay or mismatch DPoP proof
    STS-->>Caller: invalid_dpop_proof
```

Required DPoP inputs:

```bash
export MINT_STS_LIVE_DPOP_ACTOR_TOKEN_FILE="$PWD/.secrets/actor-dpop.jwt"
export MINT_STS_LIVE_DPOP_PROOF_FILE="$PWD/.secrets/dpop-proof.jwt"
export MINT_STS_LIVE_DPOP_MISMATCH_PROOF_FILE="$PWD/.secrets/dpop-wrong-htu.jwt"
```

The positive proof must use `htm=POST`, `htu=$MINT_STS_LIVE_TOKEN_ENDPOINT`, a
fresh `jti`, and the holder public JWK. Expected evidence:

```text
dpop_exchange_status=200
dpop_token_type=DPoP
dpop_cnf_jkt_present=true
dpop_proof_replay_status=400
dpop_proof_replay_error=invalid_dpop_proof
dpop_proof_mismatch_status=400
dpop_proof_mismatch_error=invalid_dpop_proof
```

## Checked-In Harness

The checked-in harness runs these legs and prints redacted evidence:

```bash
./scripts/real_okta_curl_e2e.sh
```

For Docker runtime proof, run:

```bash
./scripts/docker_real_okta_e2e.sh
```

The harness expects file-backed inputs under caller-controlled paths and stores
raw HTTP bodies only in a temporary `0700` directory.

For release-readiness evidence, run the full harness without partial-skip flags.
`MINT_STS_LIVE_ALLOW_PARTIAL=true` and `MINT_STS_LIVE_ALLOW_DPOP_SKIP=true` are
local debugging aids only. A run that skips introspection, revocation,
invalid-target, DPoP replay, or DPoP mismatch coverage is not release evidence.

## Observed Redacted Evidence

Latest redacted live-tenant evidence from June 22, 2026:

```text
real_okta_curl_e2e=pass
sts_base_url=http://127.0.0.1:19084
token_endpoint=http://127.0.0.1:19084/token
audience=api://chat-mcp
scope=chat.read
subject_token_sha256_prefix=077a6fd892a58b35
livez_status=200
readyz_status=200
metadata_status=200
jwks_status=200
bearer_exchange_status=200
bearer_access_token_sha256_prefix=528316b8ddc048cc
bearer_claims.iss=http://127.0.0.1:19084
bearer_claims.aud=api://chat-mcp
bearer_claims.scope=chat.read
bearer_claims.act.sub=chat-mcp
bearer_claims.client_id=chat-mcp
bearer_token_type=Bearer
introspection_before_revoke_status=200
introspection_before_revoke_active=true
revocation_status=200
introspection_after_revoke_status=200
introspection_after_revoke_active=false
actor_assertion_replay_status=400
actor_assertion_replay_error=invalid_request
dpop_exchange_status=200
dpop_access_token_sha256_prefix=48b95239c198d00e
dpop_token_type=DPoP
dpop_cnf_jkt_present=true
dpop_proof_replay_status=400
dpop_proof_replay_error=invalid_dpop_proof
dpop_proof_mismatch_status=400
dpop_proof_mismatch_error=invalid_dpop_proof
invalid_target_status=400
invalid_target_error=invalid_target
```

The observed run used a loopback STS issuer for local proof and a real upstream
Okta subject token. Public or managed deployment evidence should use the public
`OBO_STS_ISSUER` for the deployed STS instance.

## Evidence Template

```text
repo_commit=<git sha>
issuer=https://trial-5395738.okta.com/oauth2/default
token_endpoint=http://127.0.0.1:8888/token
subject_token_sha256_prefix=<redacted hash prefix>
bearer_exchange_status=200
bearer_minted_token_sha256_prefix=<redacted hash prefix>
bearer_claims.iss=<configured OBO_STS_ISSUER>
bearer_claims.aud=api://orders
bearer_claims.scope=orders.read
bearer_claims.act.sub=<actor id>
introspection_before_revoke_active=true
revocation_status=200
introspection_after_revoke_active=false
actor_assertion_replay_error=invalid_request
dpop_exchange_status=200
dpop_cnf_jkt_present=true
dpop_proof_replay_error=invalid_dpop_proof
invalid_target_error=invalid_target
```
