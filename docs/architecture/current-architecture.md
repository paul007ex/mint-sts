# Mint Secure Token Service (STS) current architecture

This document describes the current Rust STS product architecture. Gateway,
MCP, authorization-policy, and resource-server behavior are included only where they define
the STS boundary.

## Table of contents

1. [Product boundary](#product-boundary)
2. [Runtime flow](#runtime-flow)
3. [Crate ownership](#crate-ownership)
4. [RFC 8693 exchange semantics](#rfc-8693-exchange-semantics)
5. [Signing profile](#signing-profile)
6. [Replay and revocation state](#replay-and-revocation-state)
7. [HTTP surface](#http-surface)
8. [CLI surface](#cli-surface)
9. [Docker and Kubernetes](#docker-and-kubernetes)
10. [Gateway and MCP integration](#gateway-and-mcp-integration)
11. [Release evidence expectations](#release-evidence-expectations)
12. [Boundary ownership](#boundary-ownership)

## Product boundary

Mint Secure Token Service (STS) is a Security Token Service for OAuth 2.0 Token Exchange
(RFC 8693). It validates an incoming subject token plus actor/client
credentials, applies target and scope policy, and mints a narrowed downstream
access token.

It owns:

- RFC 8693 `/token` validation and response shaping
- subject-token issuer and audience verification
- actor-token validation for delegation
- OAuth client authentication when policy requires it
- `sub` preservation and `act.sub` construction
- audience/resource/scope downscoping
- replay and revocation enforcement
- signing and public JWKS publication
- STS-issued token introspection and revocation

Adjacent components own:

- Authorization server / identity provider: browser login, `/authorize`, user
  consent, sessions, refresh tokens, ID tokens, and UserInfo.
- Gateway / relying party: MCP route selection, protected-resource metadata,
  MCP challenges, and downstream token forwarding.
- Resource server: business authorization and resource-request token/DPoP
  validation.

## Runtime flow

This section is the compact runtime view. The packet-level delegation and
impersonation swimlanes live in
[`obo-packet-flows.md`](obo-packet-flows.md).

```mermaid
sequenceDiagram
    autonumber
    actor User as Resource Owner / user
    participant Browser as Browser / user agent
    participant AS as Authorization Server / configured issuer
    participant MCP as MCP Client / agent app
    participant RP as Agent Gateway / relying party
    participant STS as Mint STS HTTP service
    participant State as Replay and revocation state
    participant RS as Resource Server API or MCP backend

    User->>MCP: Start tool or resource action
    MCP->>Browser: Launch or resume upstream login when needed
    Browser->>AS: External subject-token acquisition, for example /authorize with PKCE
    AS-->>MCP: Subject token or upstream OAuth result
    MCP->>RP: MCP/API request carrying upstream subject token
    RP->>STS: POST /token with grant_type token-exchange
    Note over RP,STS: subject_token, subject_token_type access_token, actor_token, actor_token_type jwt, audience or resource, scope, optional client_assertion, optional DPoP proof
    STS->>AS: Load configured issuer JWKS/trust material at bootstrap
    AS-->>STS: Public issuer signing keys
    STS->>STS: Validate subject signature, issuer, audience, exp, actor/client auth, target, scope
    STS->>STS: Resolve target policy including require_dpop
    alt Target requires DPoP and proof is missing or invalid
        STS-->>RP: 400 invalid_dpop_proof
    else Target permits Bearer and no DPoP proof is present
        STS->>State: Record actor or client assertion replay key
        State-->>STS: First use accepted or replay rejected
        STS-->>RP: Bearer STS access_token without cnf
    else Valid DPoP proof is present
        STS->>State: Record actor or client assertion replay key plus DPoP proof key
        State-->>STS: First use accepted or replay rejected
        STS-->>RP: DPoP STS access_token with cnf.jkt
    end
    RP->>RS: API or MCP request with scoped STS-issued token
    Note over RS: Resource server validates token and owns resource-request DPoP proof validation when cnf.jkt is present
    RS->>STS: Optional POST /introspect with token and client_assertion
    STS->>State: Check bounded revocation fingerprint
    STS-->>RS: active plus issuer, subject, audience, scope, client_id, exp
    RP->>STS: Optional POST /revoke with STS-issued token and client_assertion
    STS->>State: Store bounded revocation fingerprint until token expiry
```

The issued delegation token preserves the user as `sub` and records the actor in
`act.sub`.

Incoming subject-token claims are issuer-owned. Mint STS validates them but does
not forward the broad subject token to the resource server:

```json
{
  "iss": "https://dev-example.okta.com/oauth2/example",
  "sub": "00u-example-user",
  "aud": "api://obo",
  "scp": ["openid", "profile", "email"],
  "cid": "0oa-example-client"
}
```

The Mint STS-issued token is narrower, names Mint STS as issuer, preserves the
subject, selects the downstream audience, and records delegation actor context:

```json
{
  "iss": "https://sts.example",
  "sub": "00u-example-user",
  "aud": "api://databricks-mcp",
  "scope": "databricks.read",
  "act": {
    "sub": "databricks-mcp"
  },
  "client_id": "agentgateway"
}
```

## Crate ownership

```mermaid
flowchart TB
    CLI["mint-sts-cli<br/>serve, smoke, exchange, key ops"]
    HTTP["sts-http<br/>routes, wire errors, side effects"]
    Exchange["sts-exchange<br/>side-effect-free issuance plan"]
    Core["sts-core<br/>claim shaping and gates"]
    Verify["sts-verify<br/>issuer/JWKS validation"]
    Dpop["sts-dpop<br/>RFC 9449 proof validation"]
    Replay["sts-replay<br/>replay and revocation stores"]
    Jose["sts-jose<br/>JWK/JWKS/signing backend"]
    Config["sts-config<br/>explicit runtime config"]

    CLI -->|"runs HTTP service and helpers"| HTTP
    HTTP -->|"plans exchange"| Exchange
    HTTP -->|"loads resolved config"| Config
    HTTP -->|"validates subject issuer"| Verify
    HTTP -->|"validates token-endpoint DPoP"| Dpop
    HTTP -->|"records replay and revocation"| Replay
    HTTP -->|"signs and publishes JWKS"| Jose
    Exchange -->|"uses policy and gates"| Core
    Exchange -->|"reads target/config model"| Config
    Verify -->|"uses JWKS parsing"| Jose
    Jose -->|"uses claim types"| Core
```

`sts-http` is the transport/runtime adapter. It owns HTTP parsing, route names,
wire errors, health, metrics, audit emission, and side-effect execution.

`sts-exchange` is the transport-neutral exchange planning boundary. It owns
request-shape validation, mode selection, target/scope resolution, common
authorization gates, signing-policy decisions, endpoint derivation, and
side-effect-free issuance plans.

Signing execution, replay writes, DPoP replay recording, network IO, and audit
recording stay in their owning runtime/provider crates.

## RFC 8693 exchange semantics

The supported primary exchange is access-token-to-access-token OBO:

```http
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<subject access token>
subject_token_type=urn:ietf:params:oauth:token-type:access_token
requested_token_type=urn:ietf:params:oauth:token-type:access_token
audience=<target audience>
scope=<requested downstream scope>
actor_token=<trusted actor token for delegation>
actor_token_type=urn:ietf:params:oauth:token-type:jwt
```

When client authentication policy requires private-key JWT, client
authentication is separate from the actor token:

```text
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<gateway or client OAuth authentication assertion>
```

Do not put the actor assertion in `client_assertion`. The actor token determines
the delegation actor that appears in `act`; the client assertion authenticates
the OAuth client calling the token endpoint.

Delegation requires valid actor context and produces `act`. Impersonation is an
explicit policy path and omits `act`; it must not be confused with delegation.

Common gates must apply to every exchange path:

- subject token verification
- actor token or client authentication as required by the selected mode
- target allowlist
- target-specific actor/client binding when configured
- scope downscoping
- `may_act` or equivalent delegation authorization when configured
- replay enforcement
- signing-policy enforcement

## Signing Profile

Local PQC issuance requires ML-DSA-87. The explicit RS256 profile below is selected by
runtime configuration and loaded during bootstrap. The server refuses to start
when required signing configuration is missing, malformed, or inconsistent with
the configured public JWKS metadata.

```bash
STS_SIGNING_ALG=RS256
STS_PQC_PREFERRED=false
STS_ALLOW_NON_PQC=true
STS_INBOUND_PQC_PREFERRED=false
STS_ALLOW_NON_PQC_INBOUND=true
STS_INBOUND_ASSERTION_ALGS=RS256
STS_SUBJECT_TOKEN_SIGNING_ALGS=RS256
```

OAuth clients do not choose the STS signing algorithm with a request parameter.
The STS selects the signing behavior from deployment policy and target policy.

## Replay and revocation state

Single-process local deployments may use in-memory state:

```bash
STS_REPLAY_BACKEND=memory
STS_REVOCATION_BACKEND=memory
```

Multi-replica deployments require shared state. Without shared state, one pod
cannot reliably reject replay or observe revocation performed by another pod.

```mermaid
flowchart LR
    PodA["Mint STS pod A"]
    PodB["Mint STS pod B"]
    Ready["GET /readyz<br/>fail closed on state outage"]
    Replay["Assertion replay state<br/>actor_token jti<br/>client_assertion jti"]
    Dpop["DPoP proof replay state<br/>proof jti plus htm/htu"]
    Revoke["Revocation state<br/>bounded STS token fingerprint"]
    Store["Shared backend<br/>file POSIX/RWX or Redis/Valkey"]

    PodA --> Ready
    PodB --> Ready
    PodA --> Replay
    PodA --> Dpop
    PodA --> Revoke
    PodB --> Replay
    PodB --> Dpop
    PodB --> Revoke
    Replay --> Store
    Dpop --> Store
    Revoke --> Store
    Store --> Replay
    Store --> Dpop
    Store --> Revoke
```

Supported shared-state options are file-backed state on a suitable shared POSIX
volume and feature-gated Redis/Valkey. Redis/Valkey should use TLS, credentials,
deployment-specific key prefixes, bounded TTLs, and fail-closed readiness.

## HTTP surface

The STS HTTP surface is intentionally small:

| Endpoint | Purpose |
| --- | --- |
| `POST /token` | RFC 8693 token exchange |
| `GET /jwks` | public STS signing keys |
| `GET /.well-known/oauth-authorization-server` | RFC 8414 authorization-server metadata for the STS issuer |
| `POST /introspect` | authenticated STS-issued token introspection |
| `POST /revoke` | authenticated STS-issued token revocation |
| `GET /livez` | process liveness |
| `GET /readyz` | startup dependency and state-store readiness |
| `GET /openapi.json` | curated OpenAPI document |
| `GET /metrics` | optional Prometheus-style metrics when enabled |

No `/gateway_exchange`, MCP route, protected-resource metadata, or browser login
route belongs in `sts-http`.

## CLI surface

`mint-sts-cli` is the operator and developer entry point:

```bash
mint-sts-cli --help
mint-sts-cli bootstrap-check
mint-sts-cli serve
mint-sts-cli smoke
mint-sts-cli exchange --help
```

The `exchange` helper posts the same RFC 8693 form a REST caller would send. It
redacts submitted tokens and minted tokens by default; use decoded claims and
hashes as evidence instead of raw credentials.

Source checkout developers can run the same commands through Cargo, for example
`cargo run -p mint-sts-cli -- serve`. Product docs should prefer the installed
CLI form when describing user workflows.

## Docker and Kubernetes

Docker is currently a local image build path. Runtime keys, JWKS, target policy,
Redis URLs, and tenant configuration must be supplied at runtime with env vars
and read-only mounts.

Kubernetes and Terraform deployment references live under `deploy/`. The
reference deployment should keep `replicas=1` unless shared replay and
revocation state is configured. For HA, prove:

- multiple STS replicas are ready
- replayed actor tokens or client assertions are rejected across replicas
- revoked tokens introspect inactive across replicas
- state backend outage fails closed
- no raw secrets appear in pod logs, Terraform outputs, or evidence artifacts

## Gateway and MCP integration

The supported integration is gateway-driven token exchange:

```mermaid
flowchart LR
    Client["MCP client / agent app"]
    Gateway["Gateway / relying party<br/>MCP metadata, challenges, routing"]
    STS["Mint STS<br/>RFC 8693 token service"]
    State["Replay and revocation state"]
    Backend["Resource server / MCP backend"]
    STSJWKS["GET /jwks<br/>STS public signing keys"]
    Metadata["GET /.well-known/oauth-authorization-server<br/>STS issuer metadata"]
    Ops["/livez /readyz /openapi.json /metrics"]

    Client -->|"MCP/API request with upstream subject token"| Gateway
    Client -->|"GET RFC 9728 protected-resource metadata"| Gateway
    Gateway -->|"POST /token<br/>grant_type token-exchange<br/>actor_token plus optional client_assertion<br/>optional DPoP proof"| STS
    STS -->|"validate subject, actor/client, target, scope, replay, DPoP policy"| STS
    STS -->|"record assertion replay, DPoP replay, revocation checks"| State
    State -->|"accepted or rejected"| STS
    STS -->|"scoped STS access token<br/>sub preserved, act set for delegation<br/>aud/scope narrowed, optional cnf.jkt"| Gateway
    Gateway -->|"forward one scoped STS token"| Backend
    Backend -->|"GET /jwks or POST /introspect"| STS
    Backend -->|"validate issuer, aud, scope, sub, act, cnf"| Backend
    STS --> STSJWKS
    STS --> Metadata
    STS --> Ops
```

Gateway-owned behavior:

- edge authentication
- MCP route policy
- RFC 9728 protected-resource metadata and `WWW-Authenticate` challenges
- caller-token validation before exchange
- stripping the broad subject bearer
- forwarding exactly one scoped STS-issued token downstream

STS-owned behavior:

- RFC 8693 token exchange
- actor-token validation
- optional private-key JWT client authentication
- target/scope/signing/replay policy
- `sub`, `act`, `aud`, `scope`, and `cnf` claim shaping

## Release evidence expectations

Do not treat deterministic fixtures as live release proof.

Accepted evidence categories are separate:

- local Rust gates: fmt, workspace tests, Clippy, architecture guard, RFC matrix,
  security audit loop
- Docker proof: image build, smoke, runtime config injection, non-root runtime
- Terraform/Kubernetes proof: static validation, plan/apply, rollout,
  live health/readiness, shared-state behavior where HA is claimed
- real tenant proof: configured issuer, fresh subject token, real `/token`
  exchange, redacted claims, introspection/revocation, negative cases
- gateway proof: no-token 401, subject-token acceptance, STS exchange call,
  backend receives only scoped STS token, no raw bearer leakage

Skipped release-required gates must be recorded as skipped, not passing.

## Boundary ownership

| Capability | Owner |
| --- | --- |
| OAuth authorization server login, consent, browser sessions, refresh tokens, ID tokens, and UserInfo | Identity provider or authorization server. |
| MCP protected-resource metadata, challenges, route policy, and backend forwarding | Gateway and MCP/resource-server layer. |
| RFC 8693 token exchange, claim shaping, signing, replay, revocation, introspection, and JWKS | Mint STS. |
| KMS/HSM key custody | Future signing-provider work; the current runtime uses the file signing provider. |
| JWE, encrypt/decrypt APIs, VPN posture, and unrelated platform security services | Separate product surfaces. |
| Hosted/public release readiness | Successful release workflow artifacts plus release-mode evidence; local `--skip-heavy` runs are local engineering checks. |
