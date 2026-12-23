# Mint Secure Token Service (STS)

OAuth 2.0 Security Token Service for RFC 8693 token exchange.

[![Rust](https://img.shields.io/badge/Rust-2024-f74c00?logo=rust&logoColor=white)](Cargo.toml)
[![RFC 8693](https://img.shields.io/badge/RFC-8693%20Token%20Exchange-2f80ed)](docs/conformance/rfc8693-token-exchange-matrix.csv)
[![DPoP](https://img.shields.io/badge/RFC-9449%20DPoP-7b61ff)](crates/sts-dpop)
[![JOSE](https://img.shields.io/badge/JOSE-JWK%20%7C%20JWKS%20%7C%20JWS-0f766e)](crates/sts-jose)
[![License](https://img.shields.io/badge/license-Elastic%202.0-111827)](LICENSE)

Mint Secure Token Service (STS) exchanges a validated upstream access token and
authorized actor/client context for a narrower downstream access token. The
common path is OAuth 2.0 Token Exchange / on-behalf-of flow: an identity
provider such as Okta authenticates the user, a gateway or trusted actor calls
Mint STS, and the resource server receives only the scoped STS-issued token it
should accept.

## Contents

1. [What Mint STS Does](#1-what-mint-sts-does)
2. [Security Architecture At A Glance](#2-security-architecture-at-a-glance)
3. [Trust Boundaries And Component Ownership](#3-trust-boundaries-and-component-ownership)
4. [RFC 8693 Token Exchange Profile](#4-rfc-8693-token-exchange-profile)
5. [Delegation, Impersonation, And Actor Claims](#5-delegation-impersonation-and-actor-claims)
6. [DPoP Sender-Constrained Tokens](#6-dpop-sender-constrained-tokens)
7. [Replay, Revocation, And Shared State](#7-replay-revocation-and-shared-state)
8. [Okta Tenant Prerequisites](#8-okta-tenant-prerequisites)
9. [Full Okta OBO Packet Flow](#9-full-okta-obo-packet-flow)
10. [Token Claim Contract](#10-token-claim-contract)
11. [HTTP Endpoint Surface](#11-http-endpoint-surface)
12. [Configuration Reference](#12-configuration-reference)
13. [Run Locally With The CLI](#13-run-locally-with-the-cli)
14. [Exchange A Token With Curl](#14-exchange-a-token-with-curl)
15. [Python Client SDK](#15-python-client-sdk)
16. [Validation And Evidence](#16-validation-and-evidence)
17. [Docker Runtime](#17-docker-runtime)
18. [Kubernetes And Terraform Reference Deployment](#18-kubernetes-and-terraform-reference-deployment)
19. [Packages And Install Surfaces](#19-packages-and-install-surfaces)
20. [Release Shape](#20-release-shape)
21. [Workspace Layout](#21-workspace-layout)
22. [Documentation Map](#22-documentation-map)
23. [License](#23-license)
24. [Support And Security](#24-support-and-security)

## 1. What Mint STS Does

Mint STS implements the OAuth 2.0 Token Exchange grant from RFC 8693 for the
current access-token-to-access-token profile.

| Capability | Current contract |
| --- | --- |
| RFC 8693 token exchange | `POST /token` accepts form-encoded token-exchange requests. |
| Delegation | Preserves the user as `sub` and records the actor in `act.sub`. |
| Impersonation | Supported only through explicit policy; minted token omits `act`. |
| Downscoping | Resolves target audience/resource and narrows scopes by policy. |
| DPoP proof validation | Validates token-endpoint DPoP proofs for method, URI, replay, key, and timing. |
| Sender-constrained tokens | Can bind minted access tokens to the DPoP public-key thumbprint with `cnf.jkt`. |
| Client authentication | Supports private-key JWT for token, introspection, and revocation callers. |
| Discovery metadata | Publishes authorization-server metadata for the configured STS issuer. |
| JWKS | Publishes public STS signing keys at `/jwks`. |
| Introspection | Implements authenticated online validation for STS-issued access tokens. |
| Revocation | Revokes STS-issued access tokens by bounded token fingerprint. |
| Replay control | Supports in-memory, file-backed, and feature-gated Redis/Valkey state. |
| Python package | Thin local client SDK that calls the Rust STS service over RFC 8693 HTTP. |

## 2. Security Architecture At A Glance

```mermaid
flowchart LR
    RO[Resource Owner<br/>subject user]
    AS[Authorization Server<br/>configured issuer such as Okta]
    Client[MCP Client<br/>or agent app]
    RP[Relying Party<br/>gateway or trusted actor]
    STS[Security Token Service<br/>Mint STS]
    Policy[Target policy<br/>aud, scope, actors, require_dpop]
    State[Shared state<br/>replay and revocation]
    RS[Resource Server<br/>API or MCP backend]

    RO -->|authenticates| AS
    AS -->|subject access token| Client
    Client -->|request with subject token| RP
    RP -->|RFC 8693 POST /token<br/>subject, actor, target, scope| STS
    RP -. DPoP proof when target requires it .-> STS
    STS -->|evaluate target rules| Policy
    STS -->|record first use<br/>and revocation checks| State
    STS -->|scoped STS token<br/>Bearer or DPoP with cnf.jkt| RP
    RP -->|scoped STS token| RS
    RS -. GET /jwks and optional POST /introspect .-> STS

    classDef issuer fill:#fee2e2,stroke:#dc2626,color:#111827
    classDef gateway fill:#dcfce7,stroke:#16a34a,color:#052e16
    classDef sts fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e
    classDef state fill:#f3e8ff,stroke:#7c3aed,color:#2e1065
    classDef resource fill:#fef9c3,stroke:#ca8a04,color:#422006
    class AS issuer
    class Client,RP gateway
    class STS sts
    class Policy,State state
    class RS resource
```

Mint STS owns token exchange, signing, JWKS, replay, revocation, introspection,
authorization-server metadata, and token-endpoint DPoP proof validation. The
gateway owns edge authentication, MCP protected-resource metadata, route policy,
and downstream request shaping.

## 3. Trust Boundaries And Component Ownership

| Component | Owns |
| --- | --- |
| Authorization Server / configured issuer | User authentication, upstream subject-token issuance, upstream issuer JWKS. |
| Gateway / relying party / actor | Edge authentication, route policy, actor context, optional client authentication, downstream request shaping. |
| Mint STS | RFC 8693 exchange, subject validation, actor/client validation, target/scope policy, signing, JWKS, replay, revocation, introspection, metadata, token-endpoint DPoP. |
| Resource server | Business authorization and validation of scoped STS token issuer, audience, scope, `sub`, optional `act`, and optional DPoP request proof. |

Mint STS should be integrated behind a gateway or trusted caller. Do not forward
broad user/IdP tokens to downstream resource servers when a scoped STS token is
expected.

## 4. RFC 8693 Token Exchange Profile

Mint STS supports the access-token-to-access-token RFC 8693 profile used by the
current OBO and impersonation paths.

| RFC 8693 field | Mint STS usage |
| --- | --- |
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange`. |
| `subject_token` | Fresh upstream user/workload access token from the configured issuer. |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:access_token`. |
| `requested_token_type` | Optional; when supplied, use `urn:ietf:params:oauth:token-type:access_token`. |
| `actor_token` | Delegation context naming the gateway or actor. This is separate from client authentication. |
| `actor_token_type` | `urn:ietf:params:oauth:token-type:jwt` when actor assertions are used. |
| `client_assertion` | Optional private-key JWT client authentication for the token endpoint caller. |
| `audience` or `resource` | Downstream target selected by policy. |
| `scope` | Requested downstream scope; Mint STS narrows by target policy. |

OAuth-shaped errors are returned as JSON with no-store headers. Expected error
classes include `invalid_client`, `invalid_request`, `invalid_target`,
`invalid_scope`, `unsupported_grant_type`, `temporarily_unavailable`, and
`server_error`.

## 5. Delegation, Impersonation, And Actor Claims

Delegation keeps the user identity and makes the actor explicit:

```json
{
  "iss": "https://sts.example.com",
  "sub": "user@example.com",
  "aud": "api://orders",
  "scope": "orders.read",
  "act": {
    "sub": "agentgateway"
  },
  "client_id": "agentgateway"
}
```

Impersonation is policy-driven and omits `act`:

```json
{
  "iss": "https://sts.example.com",
  "sub": "service-account@example.com",
  "aud": "api://orders",
  "scope": "orders.read",
  "client_id": "agentgateway"
}
```

When actor subject binding is enabled, the actor assertion includes
`sub_tok_hash = base64url(SHA-256(subject_token))`. Mint STS rejects an actor
assertion that is not bound to the submitted subject token.

## 6. DPoP Sender-Constrained Tokens

DPoP proof validation is always available on `/token`. Runtime behavior is:

| Request shape | Result |
| --- | --- |
| No `DPoP` header and target permits Bearer | `token_type=Bearer`; minted token omits `cnf`. |
| Valid `DPoP` header | `token_type=DPoP`; minted token includes `cnf.jkt`. |
| Missing `DPoP` header and target policy has `require_dpop=true` | `400 invalid_dpop_proof`; no access token. |
| Malformed, mismatched, duplicate, stale, or replayed DPoP proof | `400 invalid_dpop_proof`; no access token. |

Resource servers that accept DPoP-bound STS tokens must validate a fresh
resource-request DPoP proof and match its holder-key thumbprint to `cnf.jkt`.
Mint STS validates the token-endpoint proof. Resource servers own DPoP proof
validation on later resource requests.

## 7. Replay, Revocation, And Shared State

Minting is stateless, but replay and revocation are not.

| Backend | Use |
| --- | --- |
| `memory` | Single-process local development and deterministic tests. |
| `file` | Shared POSIX/RWX storage with atomic create-new semantics. |
| `redis` / `valkey` | Feature-gated shared state for multi-replica deployments. |

File-backed state:

```bash
STS_REPLAY_BACKEND=file
STS_REPLAY_DIR=/var/lib/mint-sts/replay
STS_REVOCATION_BACKEND=file
STS_REVOCATION_DIR=/var/lib/mint-sts/revocation
```

`/readyz` checks signing/JWKS material and configured replay/revocation backend
health. File-backed readiness creates, syncs, and deletes a probe file, so a
read-only or unavailable state mount fails readiness before the first exchange.

## 8. Okta Tenant Prerequisites

Real Okta OBO evidence requires a subject access token issued by the same Okta
Authorization Server Mint STS trusts.

| Okta / deployment input | Mint STS setting |
| --- | --- |
| Custom Authorization Server issuer | `IDP_ISSUER` or `OKTA_ISSUER`. |
| Issuer JWKS | `IDP_JWKS_URI` or `IDP_JWKS_FILE`. |
| Upstream subject-token audience | `EXPECTED_SUBJECT_AUD`, for example `api://obo`. |
| Downstream resource audience | Target policy plus request `audience`, for example `api://chat-mcp`. |
| Actor identity | `ACTOR_IDS`, `GATEWAY_ACTOR_ID`, and target-policy actor bindings. |
| Client authentication | `CLIENT_IDS`, `CLIENT_JWKS_FILE`, and exact assertion audience. |
| DPoP-required targets | Target policy `require_dpop=true`. |

Do not replace missing, expired, wrong-issuer, or wrong-audience live subject
tokens with synthetic fixtures and call the result release evidence.

## 9. Full Okta OBO Packet Flow

In the common Okta-backed OBO path, an MCP client or agent app obtains or holds
a subject access token from Okta, then an agent gateway or relying party calls
Mint STS to obtain the downscoped downstream token. The upstream authorization
leg is external context; Mint STS starts at `POST /token`.

```mermaid
sequenceDiagram
    autonumber
    actor User as Resource Owner / user
    participant Browser as Browser / user agent
    participant AS as Authorization Server / configured issuer
    participant MCP as MCP Client / agent app
    participant RP as Agent Gateway / relying party
    participant Policy as Target policy api://chat-mcp
    participant STS as Mint STS token endpoint
    participant State as Replay and revocation state
    participant RS as Resource Server API or MCP backend

    rect rgb(239, 246, 255)
    User->>MCP: Start tool or resource action
    MCP->>Browser: Launch or resume upstream login when needed
    Browser->>AS: External auth flow such as /authorize with PKCE
    AS-->>MCP: Subject access token with iss, sub, aud api://obo, scp
    end
    rect rgb(220, 252, 231)
    MCP->>RP: MCP/API request carrying upstream subject token
    RP->>STS: POST /token grant_type token-exchange
    Note over RP,STS: subject_token, actor_token, audience api://chat-mcp, scope chat.read
    RP->>STS: DPoP proof with htm POST and htu Mint STS /token
    end
    rect rgb(254, 226, 226)
    STS->>AS: Load configured issuer JWKS/trust material at bootstrap
    AS-->>STS: Public issuer signing keys
    end
    rect rgb(224, 242, 254)
    STS->>Policy: Check allowed audience, scope, actor, client, require_dpop=true
    STS->>STS: Validate subject iss, aud, exp, signature, actor, target, scope, DPoP
    STS->>State: Record actor/client assertion replay keys
    STS->>State: Record DPoP proof replay key
    end
    rect rgb(220, 252, 231)
    STS-->>RP: 200 access_token token_type DPoP with sub, act.sub, aud api://chat-mcp, cnf.jkt
    RP->>RS: MCP or API call with scoped STS token
    end
    rect rgb(254, 249, 195)
    RS->>STS: Optional POST /introspect with token and client_assertion
    STS-->>RS: active true or false
    end
    rect rgb(255, 237, 213)
    RP->>STS: POST /token for same target without DPoP header
    STS->>Policy: require_dpop=true for api://chat-mcp
    STS-->>RP: 400 invalid_dpop_proof and no access token
    end
```

Real Okta lab prerequisites that make the diagram runnable:

| Runtime value | Required shape |
| --- | --- |
| `IDP_ISSUER` / `OKTA_ISSUER` | Okta custom Authorization Server issuer, not an unrelated org issuer. |
| `IDP_JWKS_URI` or `IDP_JWKS_FILE` | JWKS that contains the subject-token signing `kid`. |
| `EXPECTED_SUBJECT_AUD` | Upstream subject-token audience, for example `api://obo`. |
| `STS_INBOUND_ASSERTION_ALGS` and `STS_SUBJECT_TOKEN_SIGNING_ALGS` | `RS256` for the current Okta classical-token lab profile. |
| `STS_ALLOW_NON_PQC_INBOUND` | `true` for the current Okta RS256 subject-token proof. |
| Target policy | Downstream `audience`, allowed scope, allowed actor/client, and `require_dpop` when DPoP is mandatory. |

For deeper delegation and impersonation swimlanes, see
[OBO packet flows](docs/architecture/obo-packet-flows.md). For the real Okta +
installed Python SDK + DPoP proof swimlane, see
[live Okta OBO lab](docs/conformance/live-okta-obo-lab.md#real-python-dpop-swimlane).

## 10. Token Claim Contract

| Claim | Behavior |
| --- | --- |
| `iss` | The configured STS issuer. Must match metadata issuer. |
| `sub` | Preserved from the validated subject token for delegation. |
| `aud` | The resolved downstream audience/resource from target policy. |
| `scope` | Downscoped request scope. Mint STS emits `scope`, not `scp`. |
| `act` | Present for delegation; `act.sub` names the actor. |
| `client_id` | Authenticated caller/client for the token endpoint request. |
| `cnf.jkt` | Present only for DPoP-bound minted tokens. |
| `exp`, `iat`, `jti` | Bounded issued-token lifetime and replay identifier. |

Safe evidence can include issuer, audience, scope, token type, `act.sub`,
whether `cnf.jkt` is present, `kid`, expiration, and SHA-256 prefixes. Do not
print raw tokens or proofs.

## 11. HTTP Endpoint Surface

| Endpoint | Purpose |
| --- | --- |
| `POST /token` | RFC 8693 token exchange. |
| `GET /jwks` | Public STS signing keys. |
| `GET /.well-known/oauth-authorization-server` | Authorization-server metadata for the STS issuer. |
| `POST /introspect` | RFC 7662-style active/inactive validation for STS-issued access tokens. |
| `POST /revoke` | RFC 7009-style revocation for STS-issued access tokens. |
| `GET /livez` | Process liveness. |
| `GET /readyz` | Runtime readiness, including configured state backends. |
| `GET /openapi.json` | Curated OpenAPI contract. |
| `GET /metrics` | Optional metrics when `STS_ENABLE_METRICS=true`. |

Gateway-owned MCP protected-resource metadata, challenges, routing, and
business authorization are intentionally outside this STS HTTP surface.

## 12. Configuration Reference

Deployments provide tenant, issuer, key, Redis, and target-policy values through
environment variables, mounted files, or a secret manager. Source code keeps
those deployment-specific values explicit at runtime.

Required runtime inputs include:

| Setting | Purpose |
| --- | --- |
| `IDP_ISSUER` or `OKTA_ISSUER` | Expected issuer for subject tokens. |
| `EXPECTED_SUBJECT_AUD` | Expected subject-token audience. |
| `STS_SUBJECT_TOKEN_SIGNING_ALGS` | Allowed subject-token JWS algorithms. |
| `OBO_STS_ISSUER` | Public issuer for minted STS tokens and metadata. |
| `OBO_STS_KEY_FILE` | Private STS signing key file. |
| `ACTOR_IDS` or `GATEWAY_ACTOR_ID` | Authorized actor identities. |
| `ACTOR_JWKS_FILE` | Actor-token trust anchor. |
| `CLIENT_JWKS_FILE` | Client-auth trust anchor when client authentication is required. |
| `TARGET_POLICY_JSON` or target-policy file/env inputs | Downstream audiences, scopes, actor/client bindings, and `require_dpop` target hardening. |

### Local signing

Set the signing algorithm explicitly. For the PQC build, use a matching private
AKP JWK and run the preflight with the same environment as the server.

```bash
export STS_SIGNING_ALG=ML-DSA-87
export STS_PQC_PREFERRED=true
export STS_ALLOW_NON_PQC=false
cargo run --locked -p mint-sts-cli --features pqc -- pqc preflight
```

The self-test checks the compiled provider. Run `bootstrap-check` separately with
the configured key and trust anchors. If set, `STS_PQC_PREFERRED_ALGS` must equal
`ML-DSA-87`. A missing key, unsupported build or incompatible target fails closed.
Provision a new key and update consumers before switching profiles. Never relabel a key.
Subject and assertion verification use separate issuer and algorithm policies.

The explicit classical profile uses these settings.


```bash
STS_HTTP_ADDR=127.0.0.1:8888
STS_SIGNING_ALG=RS256
STS_PQC_PREFERRED=false
STS_ALLOW_NON_PQC=true
STS_INBOUND_PQC_PREFERRED=false
STS_ALLOW_NON_PQC_INBOUND=true
STS_REPLAY_BACKEND=memory
STS_REVOCATION_BACKEND=memory
STS_ENABLE_METRICS=false
```

## 13. Run Locally With The CLI

Use the installed CLI when working from a release archive or packaged binary:

```bash
mint-sts-cli --help
mint-sts-cli bootstrap-check
mint-sts-cli serve
```

From a source checkout:

```bash
rustup update stable
cargo run -p mint-sts-cli -- --help
cargo run -p mint-sts-cli -- bootstrap-check
cargo run -p mint-sts-cli -- serve
```

`bootstrap-check` loads the same runtime configuration as `serve`, validates
keys and trust anchors, checks replay/revocation policy, and exits before
binding a socket.

## 14. Exchange A Token With Curl

Keep live tokens and assertions in local files and print only status, decoded
non-secret claims, and token hash prefixes:

```bash
export STS_TOKEN_ENDPOINT="http://127.0.0.1:8888/token"
export SUBJECT_TOKEN_FILE="$PWD/.secrets/okta-subject.jwt"
export ACTOR_TOKEN_FILE="$PWD/.secrets/actor.jwt"
export CLIENT_ASSERTION_FILE="$PWD/.secrets/client-assertion.jwt"
export TOKEN_RESPONSE_FILE="$PWD/.local/tokens/token-response.raw.json"

mkdir -p "$(dirname "$TOKEN_RESPONSE_FILE")"

curl --fail-with-body -sS -X POST "$STS_TOKEN_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -o "$TOKEN_RESPONSE_FILE" \
  -w "http_status=%{http_code}\n" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token@$SUBJECT_TOKEN_FILE" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "actor_token@$ACTOR_TOKEN_FILE" \
  --data-urlencode "actor_token_type=urn:ietf:params:oauth:token-type:jwt" \
  --data-urlencode "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
  --data-urlencode "client_assertion@$CLIENT_ASSERTION_FILE" \
  --data-urlencode "audience=api://orders" \
  --data-urlencode "scope=orders.read"
```

Print safe response metadata:

```bash
jq '{token_type, issued_token_type, expires_in, scope}' "$TOKEN_RESPONSE_FILE"
```

For a full redacted live-tenant harness, use
[`scripts/real_okta_curl_e2e.sh`](scripts/real_okta_curl_e2e.sh).

## 15. Python Client SDK

Python applications use `mint_sts` as a typed HTTP client SDK for the running
Rust service. The Rust service remains the STS implementation, signing
boundary, replay/revocation authority, DPoP validator, and policy evaluator.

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

`actor_token` is delegation context and must be paired with
`actor_token_type`; the current OBO actor assertion path uses `JWT_TOKEN_TYPE`.
Client authentication uses `client_assertion` and `client_assertion_type`.

See [python/README.md](python/README.md) and
[examples/python/README.md](examples/python/README.md).

## 16. Validation And Evidence

Use the secure audit loop during normal development:

```bash
cargo fmt --all --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
python3 scripts/security_audit_loop.py
```

For release-candidate evidence:

```bash
python3 scripts/release_readiness_gate.py --mode local
```

Release mode requires external evidence that local tests cannot manufacture:

```bash
python3 scripts/release_readiness_gate.py --mode release \
  --terraform-plan-evidence ./evidence/terraform-plan.md \
  --kubernetes-e2e-evidence ./evidence/kubernetes-e2e.md \
  --real-tenant-evidence ./evidence/real-tenant-sts.md
```

Real-tenant evidence must use a real configured issuer, real authenticated
subject token, real STS `/token` call, and redacted outputs.

## 17. Docker Runtime

Build and smoke the local image:

```bash
python3 scripts/check_docker_profiles.py
docker build -t mint-sts:local .
scripts/docker_smoke.sh mint-sts:local
docker run --rm mint-sts:local --help
```

Run with runtime configuration and mounted secrets:

```bash
docker run --rm -p 8888:8888 \
  --env-file sts.env \
  -v "$PWD/secrets:/run/secrets/sts:ro" \
  -v "$PWD/state:/var/lib/mint-sts:rw" \
  mint-sts:local serve
```

The image runs as a non-root `sts` user. Secrets stay read-only; file-backed
replay/revocation state must be mounted separately and writable.

For a complete real-tenant local Docker proof, see
[Docker Real Okta Runbook](docs/operations/docker-real-okta-runbook.md).

## 18. Kubernetes And Terraform Reference Deployment

Reference deployment assets live under `deploy/`:

| Path | Purpose |
| --- | --- |
| `deploy/kubernetes/` | Raw namespace, ConfigMap, Secret template, Deployment, Service, and Ingress manifests. |
| `deploy/terraform/kubernetes/` | Terraform module for the same Kubernetes runtime contract. |

The references mount configuration and secrets at runtime. They do not bake
tenant data, private keys, target policy, or issuer values into images.

Keep `replicas=1` unless replay and revocation use a shared backend.
Multi-replica rollout proof must show that replay, revocation, readiness,
secret rotation, and pod logs behave correctly.

## 19. Packages And Install Surfaces

| Surface | Status | Primary use |
| --- | --- | --- |
| Rust workspace | Supported for source development and review. | `cargo test --workspace`, crate-level API work, protocol tests. |
| `mint-sts-cli` archive | Supported local and hosted release artifact when the release workflow succeeds. | Operator/developer entry point for `serve`, `bootstrap-check`, `smoke`, inspection, rotation, and exchange helpers. |
| HTTP server | Supported through `mint-sts-cli serve` and Docker/local runtime configuration. | RFC 8693 `/token`, JWKS, metadata, introspection, revocation, health, metrics, and OpenAPI. |
| Docker/Kubernetes/Terraform | Reference deployment surface. | Local image builds and Kubernetes manifests/modules with explicit runtime config and secrets. |
| Python package | Local client SDK with PyPI-forward packaging. | Thin client SDK that calls the running Rust STS service over RFC 8693 HTTP. |

## 20. Release Shape

Build a local CLI archive:

```bash
MINT_STS_PACKAGE_ALLOW_SMOKE_SKIP=true scripts/package_release.sh
shasum -a 256 -c dist/SHA256SUMS
for sbom in dist/mint-sts-cli-*.spdx.json; do python3 -m json.tool "$sbom" >/dev/null; done
tar -tzf dist/mint-sts-cli-*-*.tar.gz
```

Tagged release workflows publish hosted `mint-sts-cli` archives, SPDX SBOMs,
checksums, and GitHub artifact attestations when the workflow succeeds. The
current release channel is source tags plus CLI archives; GHCR, Homebrew,
`cargo-binstall`, crates.io, PyPI, and Windows installers are tracked as
separate distribution lanes.

## 21. Workspace Layout

| Crate | Responsibility |
| --- | --- |
| `sts-core` | Claim shapes, target policy, scope resolution, and core token-exchange types. |
| `sts-exchange` | Transport-neutral exchange planning and shared authorization gates. |
| `sts-config` | Environment/config parsing and startup policy resolution. |
| `sts-verify` | Issuer, trust-anchor, subject-token, actor-token, and client assertion validation. |
| `sts-dpop` | RFC 9449 DPoP proof validation and holder-key binding. |
| `sts-replay` | Replay and revocation state abstractions and backends. |
| `sts-jose` | JOSE/JWK/JWKS signing and verification providers. |
| `sts-http` | HTTP routes, wire errors, bootstrap, readiness, metrics, and runtime side effects. |
| `mint-sts-cli` | Server entrypoint, bootstrap checks, exchange client, key/JWKS inspection, and rotation helpers. |

The dependency direction is checked by `scripts/check_architecture_boundaries.py`.
Protocol policy stays outside transport glue where practical; `sts-http` should
remain a thin runtime adapter.

## 22. Documentation Map

| Document | Purpose |
| --- | --- |
| [Documentation index](docs/README.md) | Current documentation tree and evidence rules. |
| [Current architecture](docs/architecture/current-architecture.md) | Runtime flow, crate boundaries, HTTP surface, deployment shape, and boundaries. |
| [OBO packet flows](docs/architecture/obo-packet-flows.md) | Detailed endpoint-level delegation and impersonation swimlanes. |
| [Product surface](docs/reference/product-surface.md) | Endpoint, claim, config, error, and boundary inventory. |
| [Production runbook](docs/operations/production-runbook.md) | Startup checks, alerting, rotation, incidents, rollback, and evidence handling. |
| [Agentgateway integration](docs/operations/agentgateway-sts-integration.md) | Gateway-driven STS contract for MCP/resource-server deployments. |
| [Shared replay backend](docs/architecture/shared-replay-backend.md) | Replay/revocation state model for multi-replica operation. |
| [Release security](docs/operations/release-security.md) | Archive checksums, SBOMs, attestations, and remaining release-trust work. |
| [Conformance](docs/conformance/README.md) | RFC matrix, curl pack, tester guide, and source RFC snapshots. |
| [Security policy](SECURITY.md) | Vulnerability reporting and supported versions. |
| [Contributing](CONTRIBUTING.md) | Issue-driven workflow, test expectations, and release-evidence rules. |

## 23. License

Mint Secure Token Service (STS) is source-available under the
[Elastic License 2.0](LICENSE).

You may use, copy, modify, and self-host Mint Secure Token Service (STS). You
may not provide Mint Secure Token Service (STS) to third parties as a hosted or
managed service. See [LICENSE](LICENSE) for the full terms.

Copyright (c) 2026 Paul Volosen.

## 24. Support And Security

Use GitHub issues for non-sensitive bugs, release-readiness gaps, and feature
work. Use GitHub private vulnerability reporting for suspected vulnerabilities:

https://github.com/paul007ex/mint-sts/security/advisories/new

Do not paste bearer tokens, subject tokens, actor assertions, client assertions,
private keys, Authorization headers, DPoP proofs, raw JWTs, or raw replay
identifiers into logs, tickets, issue comments, or public docs.
