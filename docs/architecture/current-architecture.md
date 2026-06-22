# Mint Secure Token Service (STS) current architecture

This document describes the current Rust STS product architecture. Gateway,
MCP, QuAuthz, and resource-server behavior are included only where they define
the STS boundary.

## Table of contents

- [Product boundary](#product-boundary)
- [Runtime flow](#runtime-flow)
- [Crate ownership](#crate-ownership)
- [RFC 8693 exchange semantics](#rfc-8693-exchange-semantics)
- [Signing profiles](#signing-profiles)
- [Replay and revocation state](#replay-and-revocation-state)
- [HTTP surface](#http-surface)
- [CLI surface](#cli-surface)
- [Docker and Kubernetes](#docker-and-kubernetes)
- [Gateway and MCP integration](#gateway-and-mcp-integration)
- [Release evidence expectations](#release-evidence-expectations)
- [Non-goals](#non-goals)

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

It does not own:

- browser login or `/authorize`
- user consent, sessions, refresh tokens, ID tokens, or UserInfo
- MCP route selection
- protected-resource metadata and MCP challenges
- gateway-side token forwarding
- resource-server business authorization

## Runtime flow

```mermaid
sequenceDiagram
    participant U as User / subject
    participant AS as Authorization Server
    participant A as Actor / client
    participant STS as Mint Secure Token Service (STS)
    participant RS as Resource server

    U->>AS: Authenticate
    AS-->>A: Subject access token
    A->>STS: POST /token with subject_token, actor_token, and optional client_assertion
    STS->>STS: Verify issuer, audience, actor, client, target, scope, replay
    STS-->>A: Scoped access token
    A->>RS: Authorization: Bearer scoped token
    RS->>STS: Optional /introspect
    STS-->>RS: active true/false
```

The issued delegation token preserves the user as `sub` and records the actor in
`act.sub`.

```json
{
  "iss": "https://sts.example",
  "sub": "user@example.com",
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
    CLI[mint-sts-cli]
    HTTP[sts-http]
    Exchange[sts-exchange]
    Core[sts-core]
    Verify[sts-verify]
    Dpop[sts-dpop]
    Replay[sts-replay]
    Jose[sts-jose]
    Config[sts-config]

    CLI --> HTTP
    HTTP --> Exchange
    HTTP --> Config
    HTTP --> Verify
    HTTP --> Dpop
    HTTP --> Replay
    HTTP --> Jose
    Exchange --> Config
    Exchange --> Core
    Verify --> Jose
    Jose --> Core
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

## Signing profiles

Mint Secure Token Service (STS) has two delivery profiles:

| Profile | Build | Runtime intent | Typical alg |
| --- | --- | --- | --- |
| Classical/default | default Cargo build | lightweight local, CI, Docker, and standard JWT ecosystems | `RS256` |
| PQC explicit | `--features pqc` | ML-DSA issuance and verification proof where downstream supports it | `ML-DSA-65` |

Classical/default example:

```bash
STS_SIGNING_ALG=RS256
STS_PQC_PREFERRED=false
STS_ALLOW_NON_PQC=true
STS_INBOUND_PQC_PREFERRED=false
STS_ALLOW_NON_PQC_INBOUND=true
STS_INBOUND_ASSERTION_ALGS=RS256
STS_SUBJECT_TOKEN_SIGNING_ALGS=RS256
```

PQC example:

```bash
cargo build --features pqc
STS_SIGNING_ALG=ML-DSA-65
STS_PQC_PREFERRED=true
STS_ALLOW_NON_PQC=false
STS_INBOUND_PQC_PREFERRED=true
STS_ALLOW_NON_PQC_INBOUND=false
STS_INBOUND_ASSERTION_ALGS=ML-DSA-65
```

PQC is policy-controlled by the STS and target configuration. OAuth clients do
not choose the minted-token signing algorithm per request.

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
    Pod1[STS pod A] --> State[(Shared replay/revocation state)]
    Pod2[STS pod B] --> State
    State --> Pod1
    State --> Pod2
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
cargo run -p mint-sts-cli -- --help
cargo run -p mint-sts-cli -- bootstrap-check
cargo run -p mint-sts-cli -- serve
cargo run -p mint-sts-cli -- smoke
cargo run -p mint-sts-cli -- exchange --help
```

The `exchange` helper posts the same RFC 8693 form a REST caller would send. It
redacts submitted tokens and minted tokens by default; use decoded claims and
hashes as evidence instead of raw credentials.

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

The supported enterprise integration is gateway-driven token exchange:

```mermaid
flowchart LR
    Client[MCP client] -->|subject token| Gateway[agentgateway / QuGateway]
    Gateway -->|RFC 8693 POST /token| STS[Mint Secure Token Service (STS)]
    STS -->|scoped token with sub and act| Gateway
    Gateway -->|one downstream bearer token| Backend[MCP backend / resource server]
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

## Non-goals

- Mint Secure Token Service (STS) is not a full OAuth authorization server.
- Mint Secure Token Service (STS) is not an MCP gateway or protected-resource metadata service.
- Mint Secure Token Service (STS) does not issue refresh tokens or ID tokens.
- Mint Secure Token Service (STS) does not provide user consent.
- Mint Secure Token Service (STS) does not claim KMS/HSM key custody until provider work lands.
- Mint Secure Token Service (STS) does not claim JWE, ML-KEM, encrypt/decrypt endpoints, or PQC VPN
  readiness from ML-DSA signing alone.
- Mint Secure Token Service (STS) does not claim hosted/public release readiness from a local
  `--skip-heavy` readiness run.
