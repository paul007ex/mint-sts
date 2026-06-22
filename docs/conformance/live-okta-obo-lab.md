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
2. [Okta Tenant Prerequisites](#okta-tenant-prerequisites)
3. [Real Python DPoP Swimlane](#real-python-dpop-swimlane)
4. [Generate Fresh Lab Inputs](#generate-fresh-lab-inputs)
5. [Leg 1: User Authenticates To Okta](#leg-1-user-authenticates-to-okta)
6. [Leg 2: Actor Calls Mint STS](#leg-2-actor-calls-mint-sts)
7. [Leg 3: Introspect The Minted Token](#leg-3-introspect-the-minted-token)
8. [Leg 4: Revoke And Recheck](#leg-4-revoke-and-recheck)
9. [Leg 5: Negative Paths](#leg-5-negative-paths)
10. [Leg 6: DPoP-Bound And DPoP-Required Exchange](#leg-6-dpop-bound-and-dpop-required-exchange)
11. [Checked-In Harness](#checked-in-harness)
12. [Observed Redacted Evidence](#observed-redacted-evidence)
13. [Evidence Template](#evidence-template)

## Protocol Map

| Lab leg | Standard or contract | Mint STS behavior |
| --- | --- | --- |
| User authorization | OAuth 2.0 / OIDC issuer contract | Okta or another configured issuer authenticates the user and issues the subject access token. |
| Token exchange | RFC 8693 Section 2.1 | `POST /token` accepts the token-exchange grant for access-token-to-access-token exchange. |
| Client authentication | RFC 7523-style private-key JWT when enabled | `client_assertion` authenticates the token endpoint caller and is separate from delegation context. |
| Discovery | RFC 8414-style authorization-server metadata | Mint STS publishes metadata for the configured `OBO_STS_ISSUER`. |
| Introspection | RFC 7662-style online validation | `/introspect` returns active/inactive state for STS-issued access tokens. |
| Revocation | RFC 7009-style revocation | `/revoke` stores a bounded fingerprint so later introspection returns inactive. |
| DPoP | RFC 9449 | A valid token-endpoint DPoP proof can bind the minted access token with `cnf.jkt`; target policy can require that binding with `require_dpop=true`. |

## Okta Tenant Prerequisites

Real OBO evidence starts with a subject access token issued by the same Okta
Authorization Server that Mint STS is configured to trust. A token from a
different issuer, audience, signing key, or scope set is tenant-configuration
evidence, not Mint STS product evidence.

Minimum tenant and runtime mapping:

| Okta / deployment input | Mint STS setting or evidence field | Requirement |
| --- | --- | --- |
| Okta custom Authorization Server issuer | `IDP_ISSUER` or `OKTA_ISSUER` | Must exactly match the subject token `iss`, for example `https://trial-5395738.okta.com/oauth2/aus13u46is3QfakEx698`. |
| Okta issuer JWKS | `IDP_JWKS_URI` or `IDP_JWKS_FILE` | Must contain the public signing key for the subject token `kid`; Mint STS loads this trust material at bootstrap. |
| Gateway/OBO resource audience | `EXPECTED_SUBJECT_AUD` | Must match the subject token `aud`; this lab uses `api://obo`. |
| Upstream scopes | subject token `scope` / `scp` | Must include the app/OBO scopes needed by the gateway path, usually `openid profile email` plus the configured API scope. |
| Downstream MCP/API audience | `TARGET_POLICY_JSON` and `MINT_STS_LIVE_AUDIENCE` | Must name the Mint STS output audience, for example `api://chat-mcp`, not the upstream Okta subject-token audience. |
| Downstream scope | target `allowed_scopes` and `MINT_STS_LIVE_SCOPE` | Must allow the requested scope, for example `chat.read`. |
| Actor identity | `ACTOR_IDS` / `GATEWAY_ACTOR_ID` | Actor assertion `iss` / `sub` must resolve to an allowed actor such as `chat-mcp`. |
| Trusted actor issuer, when used | `TRUSTED_ACTOR_ISSUERS_JSON` | Must permit the actor issuer, subject, signing `kid`, and subject-token binding policy. |
| Client authentication, when required | `CLIENT_IDS`, `CLIENT_JWKS_FILE` | Client assertion `iss` / `sub` must match an allowed client and the assertion `kid` must be in the client JWKS. |
| Assertion audience | generated actor/client assertions | Token-exchange assertions use the Mint STS issuer or exact `/token` endpoint; introspection and revocation assertions use their exact endpoint URLs. |
| DPoP-required targets | target policy `require_dpop` | If `true`, the token exchange must include a fresh valid `DPoP` header and resource servers must validate request DPoP proofs against `cnf.jkt`. |

Example target-policy shape for the lab:

```json
{
  "api://chat-mcp": {
    "allowed_scopes": ["chat.read"],
    "default_scopes": ["chat.read"],
    "allowed_actors": ["chat-mcp"],
    "allowed_clients": ["chat-mcp"],
    "require_dpop": false
  }
}
```

Subject-token acquisition must be interactive or otherwise tied to a real test
user/account in the configured Okta tenant. Reauthenticate when the token is
missing, expired, near expiry, wrong-audience, or issued by the wrong
Authorization Server. Do not replace a bad live token with a synthetic fixture
and call the result release evidence.

When using Authorization Code + PKCE, request the Okta audience and scopes that
produce the expected gateway/OBO subject token. Safe values to record in
evidence are issuer, audience, scopes, `kid`, expiration, and SHA-256 prefixes;
raw access tokens, refresh tokens, authorization codes, cookies, and client
secrets must stay out of docs, logs, and issue comments.

## Real Python DPoP Swimlane

The live Python proof uses the installed `mint-sts` wheel as the caller and the
Rust Mint STS service as the security boundary. The resource server is a logical
audience in this proof; a live resource-server call is separate integration
evidence.

```mermaid
sequenceDiagram
    autonumber
    participant RO as Resource Owner or subject user
    participant OktaAS as Okta Authorization Server and issuer
    participant Py as Installed Python SDK caller
    participant Runtime as Mint STS runtime config
    participant Policy as Target policy api://chat-mcp
    participant Health as Mint STS health endpoints
    participant STSToken as Mint STS POST /token
    participant STSJWKS as Mint STS GET /jwks
    participant STSState as Replay and revocation state
    participant RS as Resource Server boundary

    rect rgb(219, 234, 254)
    RO->>OktaAS: Authenticate and authorize upstream app or gateway
    OktaAS-->>Py: Real subject access token already stored in local 0600 file
    Note over OktaAS,Py: Harness consumes the subject-token file, upstream authorize and code exchange are tenant prerequisites
    end

    rect rgb(254, 226, 226)
    Runtime->>OktaAS: Load configured issuer metadata or JWKS at startup
    OktaAS-->>Runtime: Public signing keys for subject-token kid
    Runtime->>Runtime: Load file signer, active signing kid, actor JWKS, client JWKS, STS public JWKS
    Runtime->>Runtime: Enable classical Okta proof profile: RS256 inbound/subject token algorithms and non-PQC inbound allowed
    Runtime->>Policy: Load target audience, allowed scopes, actors, clients, require_dpop
    Note over Runtime,Policy: Current DPoP-required proof uses audience api://chat-mcp, scope chat.read, actor chat-mcp, client chat-mcp
    end

    rect rgb(243, 232, 255)
    Py->>Health: GET /livez
    Health-->>Py: 200 process alive
    Py->>Health: GET /readyz
    Health-->>Py: 200 configured dependencies and state usable
    end

    rect rgb(220, 252, 231)
    Py->>Py: Import mint_sts from installed wheel/site-packages
    Py->>Py: Read subject token, actor assertion, client assertion, and DPoP proof from local files
    Py->>STSToken: POST /token RFC 8693 form
    Note over Py,STSToken: grant_type token-exchange, subject_token file, actor_token plus actor_token_type jwt, client_assertion file, audience api://chat-mcp, scope chat.read
    Py->>STSToken: DPoP proof with htm POST and htu http://127.0.0.1:8888/token
    STSToken->>Runtime: Validate Okta issuer, subject audience, actor/client trust, signing key, target policy
    STSToken->>Policy: Check allowed scope, allowed actor, allowed client, require_dpop=true
    STSToken->>STSState: Record actor assertion replay key
    STSToken->>STSState: Record client assertion replay key when client auth is configured
    STSToken->>STSState: Record DPoP proof replay key
    STSToken->>STSToken: Validate signature, exp, target, scope, DPoP htm, htu, iat, key, replay
    STSToken-->>Py: 200 access_token token_type DPoP, aud api://chat-mcp, scope chat.read, act.sub chat-mcp, cnf.jkt present
    end

    rect rgb(254, 249, 195)
    Py->>STSJWKS: GET /jwks
    STSJWKS-->>Py: Mint STS public signing keys
    Py-->>RS: Boundary only in this harness: resource call would send scoped STS token and fresh request DPoP proof
    RS->>STSJWKS: Resource server validates Mint STS signing key when integrated
    RS->>RS: Resource server validates aud, scope, act, exp, and cnf.jkt to request-proof match when integrated
    end

    rect rgb(255, 237, 213)
    Py->>STSToken: POST /token for same DPoP-required target without DPoP header
    STSToken->>Policy: require_dpop=true for api://chat-mcp
    STSToken-->>Py: 400 invalid_dpop_proof and no access token
    Py->>STSToken: Replay same DPoP proof
    STSToken-->>Py: 400 invalid_dpop_proof
    Py->>STSToken: Send proof with wrong htu
    STSToken-->>Py: 400 invalid_dpop_proof
    end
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

Runtime and policy values that must line up for this diagram:

| Runtime or policy field | Example value or source | Why it matters |
| --- | --- | --- |
| `OKTA_ISSUER` / `IDP_ISSUER` | `https://trial-5395738.okta.com/oauth2/aus13u46is3QfakEx698` | Must equal the subject token `iss`. |
| `EXPECTED_SUBJECT_AUD` | `api://obo` | Must equal the upstream subject-token audience trusted for OBO. |
| `IDP_JWKS_URI` or `IDP_JWKS_FILE` | Okta issuer JWKS | Must contain the subject-token signing `kid`. |
| `ACTOR_IDS` / `GATEWAY_ACTOR_ID` | `chat-mcp` | Actor assertion identity accepted for delegation. |
| `CLIENT_IDS` and `CLIENT_JWKS_FILE` | `chat-mcp` and local client JWKS | Client assertion identity and signing key accepted for client auth. |
| `TARGET_POLICY_JSON` audience | `api://chat-mcp` | Output `aud` for the minted STS token. |
| `TARGET_POLICY_JSON` scopes | `chat.read` | Scope Mint STS may issue for this target. |
| `TARGET_POLICY_JSON` actors and clients | `chat-mcp` | Actor/client allowed to mint for this target. |
| `TARGET_POLICY_JSON` `require_dpop` | `true` for DPoP-required proof | Missing `DPoP` must fail with `invalid_dpop_proof`. |
| `STS_SIGNING_PROVIDER` | `file` for this local proof | Identifies the signing backend used by Mint STS. |
| `STS_SIGNING_KID` | active local signing `kid` | Must match the key published by `/jwks`. |
| `OBO_STS_KEY_FILE` | local private signing key path | Holds the STS signing key; do not print contents. |
| `STS_SIGNING_PUBLIC_JWKS_FILE` | local public JWKS path | Publishes public signing keys through `/jwks`. |
| `LOG_LEVEL` | `warn`, `info`, or equivalent deployment value | Controls runtime verbosity without printing sensitive token material. |
| `STS_INBOUND_ASSERTION_ALGS` | `RS256` | Actor/client assertions for this lab use the classical RS256 profile. |
| `STS_SUBJECT_TOKEN_SIGNING_ALGS` | `RS256` | Okta subject tokens for this lab use the classical RS256 profile. |
| `STS_INBOUND_PQC_PREFERRED` | `false` | Keeps inbound assertion policy aligned to the classical Okta lab. |
| `STS_ALLOW_NON_PQC_INBOUND` | `true` for Okta RS256 subject tokens | Allows the classical Okta subject token used by this lab. |
| `STS_PQC_PREFERRED` | `false` | Keeps STS signing policy aligned to the classical local proof. |
| `STS_ALLOW_NON_PQC` | `true` | Allows the classical local signing and verification profile used by this proof. |

The positive and negative cases expected from this proof are:

| Case | Expected result |
| --- | --- |
| Bearer exchange | `200`, `token_type=Bearer`, `cnf.jkt` absent |
| DPoP exchange | `200`, `token_type=DPoP`, `cnf.jkt` present |
| Missing DPoP for `require_dpop=true` target | `400 invalid_dpop_proof`, no access token |
| Introspection before revoke | `200`, `active=true` |
| Revocation | `200` |
| Introspection after revoke | `200`, `active=false` |
| Actor assertion replay | `400 invalid_request` |
| DPoP proof replay | `400 invalid_dpop_proof` |
| DPoP wrong `htu` | `400 invalid_dpop_proof` |
| Invalid target audience | `400 invalid_target` |

The Bearer exchange row applies to a target policy that permits Bearer. For the
DPoP-required path in this diagram, `require_dpop=true` changes the no-DPoP
request from a Bearer success into `invalid_dpop_proof`.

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
    participant User as Resource Owner / subject user
    participant Okta as Okta Authorization Server
    participant App as Upstream app / gateway

    User->>Okta: Authenticate and authorize upstream app with configured audience and scopes
    Okta-->>App: Subject access token with iss, sub, aud api://obo, scopes, kid, exp
    App->>App: Store one compact subject token in local 0600 file for the lab
    App->>App: Record only safe evidence: issuer, audience, scopes, kid, exp, SHA-256 prefix
```

The subject token must be fresh and must match the Mint STS runtime trust
configuration:

```bash
export OKTA_ISSUER="https://trial-5395738.okta.com/oauth2/default"
export EXPECTED_SUBJECT_AUD="api://obo"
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
    participant Policy as Target policy
    participant State as Replay and revocation state
    participant STS as Mint STS POST /token
    participant IdP as Authorization Server / configured issuer

    Gateway->>STS: POST /token RFC 8693 form
    Note over Gateway,STS: subject_token file, actor_token file plus actor_token_type jwt, separate client_assertion file, audience/resource, scope
    Gateway->>STS: Optional DPoP proof for sender-constrained or DPoP-required target
    STS->>IdP: Load configured issuer JWKS/trust material at bootstrap
    IdP-->>STS: Public issuer signing keys
    STS->>STS: Validate issuer, subject audience, actor assertion, client assertion, token types
    STS->>Policy: Check target audience/resource, scope, allowed actor/client, require_dpop
    alt require_dpop=true and DPoP header missing or invalid
        STS-->>Gateway: 400 invalid_dpop_proof, no access token
    else Bearer permitted or valid DPoP proof present
        STS->>State: Record actor/client assertion replay key
        opt Valid DPoP proof present
            STS->>State: Record DPoP proof replay key
        end
        STS-->>Gateway: Scoped STS access token with token_type Bearer or DPoP, sub preserved, act.sub actor, optional cnf.jkt
    end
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
    participant STS as Mint STS POST /introspect
    participant State as Replay and revocation state

    Caller->>STS: POST /introspect with STS access token and client_assertion
    STS->>STS: Authenticate online client and validate client_assertion audience
    STS->>State: Record introspection client assertion replay key
    STS->>State: Check bounded revocation fingerprint for submitted STS token
    STS->>STS: Verify signature, issuer, audience, expiry, and caller auth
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
    participant Revoke as Mint STS POST /revoke
    participant Introspect as Mint STS POST /introspect
    participant State as Replay and revocation state

    Caller->>Revoke: POST /revoke with STS access token and client_assertion
    Revoke->>Revoke: Authenticate online client and validate client_assertion audience
    Revoke->>State: Record revocation client assertion replay key
    Revoke->>State: Store bounded revoked-token fingerprint
    Revoke-->>Caller: 200 OK
    Caller->>Introspect: POST /introspect with same STS token and fresh client_assertion
    Introspect->>State: Check bounded revocation fingerprint
    Introspect-->>Caller: active=false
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
    participant Policy as Target policy
    participant State as Replay and DPoP state
    participant STS as Mint STS POST /token

    Caller->>STS: Replay actor assertion
    STS->>State: Detect actor assertion replay key
    STS-->>Caller: invalid_request
    Caller->>STS: Request disallowed audience or resource
    STS->>Policy: Target not allowed
    STS-->>Caller: invalid_target
    Caller->>STS: Request DPoP-required target without DPoP header
    STS->>Policy: require_dpop=true
    STS-->>Caller: invalid_dpop_proof
    Caller->>STS: Replay previously accepted DPoP proof
    STS->>State: Detect DPoP proof replay key
    STS-->>Caller: invalid_dpop_proof
```

Expected evidence:

```text
actor_assertion_replay_status=400
actor_assertion_replay_error=invalid_request
invalid_target_status=400
invalid_target_error=invalid_target
missing_dpop_status=400
missing_dpop_error=invalid_dpop_proof
dpop_proof_replay_status=400
dpop_proof_replay_error=invalid_dpop_proof
```

## Leg 6: DPoP-Bound And DPoP-Required Exchange

```mermaid
sequenceDiagram
    autonumber
    participant Caller as DPoP holder
    participant Policy as Target policy
    participant State as DPoP replay state
    participant STS as Mint STS POST /token

    Caller->>STS: POST /token with DPoP proof and RFC 8693 fields
    STS->>Policy: Confirm target allows or requires DPoP
    STS->>STS: Validate proof method, URI, time, jti replay, signature, and key
    STS->>State: Record DPoP proof replay key
    STS-->>Caller: 200 token_type=DPoP access token with cnf.jkt
    Caller->>STS: POST /token for require_dpop target without DPoP header
    STS->>Policy: require_dpop=true
    STS-->>Caller: invalid_dpop_proof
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
fresh `jti`, and the holder public JWK. If target policy sets
`require_dpop=true`, the same token exchange without the `DPoP` header must fail
closed with `invalid_dpop_proof`. Expected evidence:

```text
dpop_exchange_status=200
dpop_token_type=DPoP
dpop_cnf_jkt_present=true
missing_dpop_status=400
missing_dpop_error=invalid_dpop_proof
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
