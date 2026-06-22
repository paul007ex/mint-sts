# Agentgateway + Mint Secure Token Service (STS) Integration Runbook

This runbook defines the supported production integration contract. It keeps
Mint Secure Token Service (STS) as the RFC 8693 token-exchange service and
keeps MCP gateway policy, protected-resource metadata, and resource-server UX
outside `sts-http`.

## Supported Mode

The supported production mode is **`gateway_exchange`**:

1. `agentgateway` authenticates the caller at the edge.
2. `agentgateway` authorizes and routes the MCP request.
3. `agentgateway` calls Mint Secure Token Service (STS) `POST /token` using the existing RFC 8693
   token-exchange endpoint with the validated subject token, a trusted
   gateway-issued actor token, and separate client authentication when required.
4. Mint Secure Token Service (STS) validates the subject token, actor token, client authentication,
   issuer, target, scope, replay, revocation, and DPoP/cnf requirements.
5. Mint Secure Token Service (STS) returns a scoped token with `sub` preserved and `act.sub` set to
   the gateway/backend actor.
6. `agentgateway` forwards exactly one downstream authorization artifact: the
   scoped STS-issued token. It must not forward the original subject bearer in
   this mode.

`subject_passthrough` / server-driven OBO is a legacy/lab exception only. It is
valid only when explicitly configured for a narrow compatibility test. Do not
use it as the production acceptance path, and do not cite it as
release-readiness evidence for gateway-driven exchange.

`gateway_exchange` is a gateway route behavior that consumes Mint STS through
the existing `POST /token` surface. Mint STS keeps the RFC 8693 token endpoint
as the exchange contract.

## Protected-resource metadata

MCP clients also need RFC 9728 protected-resource metadata. This is separate
from RFC 8693 token exchange.

In the supported gateway-driven mode, `agentgateway` owns the MCP
client-facing metadata and challenge:

```text
MCP client
  -> GET /databricks/mcp without a usable token
  <- 401 WWW-Authenticate: Bearer resource_metadata=".../.well-known/oauth-protected-resource/databricks/mcp"

MCP client
  -> GET /.well-known/oauth-protected-resource/databricks/mcp
  <- authorization server, resource, supported scopes, bearer methods
```

The metadata tells the MCP client where and how to get or present a subject
token. The downstream scoped token is minted later when `gateway_exchange`
calls Mint STS after the gateway validates that subject token.

Any edge proxy in front of `agentgateway`, including `kgateway`, must route both
the MCP resource paths and the well-known metadata paths:

```text
/<server>/mcp
/.well-known/oauth-protected-resource/<server>/mcp
/.well-known/oauth-authorization-server/<server>/mcp
```

Mint STS serves token service endpoints and metadata for itself. The gateway
serves MCP protected-resource metadata, challenges, routing, and backend
authorization.

## Flow

```mermaid
sequenceDiagram
  autonumber
  actor User as Resource Owner subject user
  participant Client as MCP client agent app
  participant GW as agentgateway relying party
  participant Metadata as Gateway MCP metadata and challenge
  participant STS as Mint STS token endpoint
  participant JWKS as Mint STS JWKS endpoint
  participant Lifecycle as Mint STS lifecycle endpoints
  participant State as Mint STS replay and revocation state
  participant MCP as MCP backend resource server
  participant RS as Downstream resource API

  User->>Client: Start MCP initialize/list/call
  Client->>GW: MCP request without usable token
  GW->>Metadata: Build RFC 9728 protected-resource metadata and challenge
  Metadata-->>Client: 401 WWW-Authenticate plus metadata URL
  Client->>GW: MCP request with validated upstream subject token
  GW->>GW: Validate edge auth, route policy, issuer, audience, signature, expiry
  GW->>GW: Select backend target audience/resource and requested scope
  GW->>STS: POST /token RFC 8693 form
  Note over GW,STS: subject_token, actor_token plus actor_token_type jwt, optional client_assertion, target audience or resource, scope, optional DPoP proof
  STS->>STS: Validate subject, actor/client auth, target, scope, and common gates
  STS->>STS: Resolve target policy including require_dpop
  alt require_dpop=true and DPoP proof missing or invalid
    STS-->>GW: 400 invalid_dpop_proof, no access token
    GW-->>Client: Deny request with no subject token passthrough fallback
  else Bearer permitted or valid DPoP proof present
    STS->>State: Record actor/client assertion replay key
    opt Valid DPoP proof present
      STS->>State: Record DPoP proof replay key
    end
    STS-->>GW: Scoped STS token with sub preserved, act.sub actor, aud/scope narrowed, optional cnf.jkt
  end
  GW->>MCP: Forward exactly one scoped STS token
  MCP->>JWKS: GET /jwks when STS keys are not cached
  JWKS-->>MCP: Public STS signing keys
  MCP->>MCP: Validate iss, signature, aud, scope, sub, act, exp, and optional cnf.jkt
  opt Online lifecycle validation
    MCP->>Lifecycle: POST /introspect with scoped token and client_assertion
    Lifecycle->>State: Check bounded revocation fingerprint
    Lifecycle-->>MCP: active true or false plus non-secret metadata
  end
  MCP->>RS: Optional downstream call with scoped authorization context
  RS-->>MCP: Resource result
  MCP-->>GW: MCP result
  GW-->>Client: MCP tool/resource result
```

ASCII view:

```text
user subject token
  -> agentgateway edge auth + MCP route policy + RFC 9728 metadata/challenge
  -> Mint Secure Token Service (STS) POST /token RFC 8693 exchange
  -> Mint Secure Token Service (STS) replay/DPoP/revocation state
  -> scoped token { iss=STS, sub=user, act.sub=actor, aud=target, scope=downscoped, optional cnf.jkt }
  -> MCP backend validates with GET /jwks or POST /introspect
  -> downstream/resource call with scoped authorization context
```

Evidence boundaries:

- Simulated gateway exchange proof may show the gateway/RP calling Mint STS
  `POST /token`, receiving a scoped token, validating `/jwks`, and proving
  failure behavior without a live backend MCP server.
- Real downstream proof must include an MCP/backend/resource-server process that
  receives only the scoped STS token, validates it, and rejects the original
  broad subject token on backend paths.

## Boundary Contract

| Component | Owns | Must not own |
| --- | --- | --- |
| `agentgateway` | Edge authentication, MCP protected-resource metadata, challenges, routing, coarse policy, STS client call in `gateway_exchange`, single scoped-token forwarding | Mint Secure Token Service (STS) claim shaping, replay state, STS signing keys, forwarding both subject and scoped tokens |
| MCP backend | Scoped-token validation, backend/resource policy, downstream token use | Treating a broad subject token as the downstream scoped token |
| Mint Secure Token Service (STS) | RFC 8693 exchange, actor-token validation, client authentication, target/scope policy, `act`, signing, replay/revocation | MCP protected-resource metadata, MCP challenges, gateway UI |
| Resource server | Scoped token validation, audience/scope enforcement, optional introspection | Accepting broad subject tokens for scoped resource actions |

`sts-http` remains thin. Its public runtime surface is `/token`, `/jwks`,
authorization-server metadata, `/introspect`, `/revoke`, health/readiness,
OpenAPI, and optional metrics.

## Configuration Rules

The STS issuer is identity, not transport.

| Value | Rule |
| --- | --- |
| `OBO_STS_ISSUER` | Public STS issuer and metadata identity. Actor-token and client-auth assertion `aud` values must identify this issuer or the configured token endpoint accepted by policy. |
| Reachable `/token` URL | HTTP route used by the gateway to post the exchange request. In port-forwarded runs this may be loopback while `OBO_STS_ISSUER` stays public. |
| `EXPECTED_SUBJECT_AUD` | Subject-token audience accepted from the IdP. This is the broad platform/API audience, not the downstream resource audience. |
| `ACTOR_IDS` / `GATEWAY_ACTOR_ID` | Allowed actor identities. The actor token `iss`/`sub` and `kid` binding must resolve to an allowed actor. |
| `TARGET_POLICY_*` | Allowed downstream audiences, scopes, and optional target-specific `allowed_actors` / `allowed_clients`. Unknown targets or wrong actor/client-to-target bindings must fail `invalid_target`. |
| `STS_REPLAY_BACKEND` / `STS_REVOCATION_BACKEND` | Explicit backend selection. Multi-replica production proof requires shared state such as Redis/Valkey with TLS/credentials or another approved shared backend. |

Do not reuse a local port-forward URL as an actor-token or client-auth assertion
audience when the configured issuer is public. That failure is expected to
produce `invalid_client` because assertion audience validation is a
caller-authentication check.

## Required Positive Evidence

Use real tenant and endpoint evidence only. Do not use synthetic subject tokens
or fixture issuers for release readiness.

1. Gateway no-token request fails at the edge with 401.
2. Gateway request with a real subject token is accepted by edge auth.
3. Gateway calls Mint Secure Token Service (STS) `POST /token` and receives a scoped token.
4. Backend receives only the scoped STS-issued token on initialize/list/call.
5. Minted token verifies against `/jwks`.
6. Minted claims show:
   - `iss` equals `OBO_STS_ISSUER`
   - `sub` equals the subject user
   - `act.sub` equals the backend actor
   - `aud` equals exactly one downstream target
   - `scope` is downscoped to target policy
   - when configured, target policy `allowed_actors` / `allowed_clients` permits
     the actor or client for that backend profile
7. Backend/resource work succeeds with the scoped token.

## FastMCP Reference Server Contract

The FastMCP reference server should operate as a resource server in production.
`agentgateway` is the protected resource from the MCP client's perspective. It
validates the broad user token, serves RFC 9728 metadata, calls Mint Secure Token Service (STS),
strips the original subject token, and forwards only the scoped Mint STS token to
FastMCP.

FastMCP must validate the Mint STS token:

- `iss` is Mint Secure Token Service (STS)
- signature verifies against Mint STS JWKS
- `aud` equals the MCP server audience
- `scope` authorizes the requested tool
- `sub` is the preserved user
- `act.sub` identifies the gateway/actor
- broad IdP subject tokens are rejected on the backend path

Server-driven compatibility mode is allowed only for explicitly marked lab or
legacy tests. In that mode FastMCP may serve RFC 9728 metadata, validate the
broad user token, and call Mint Secure Token Service (STS) itself. That mode proves compatibility,
not the production security posture.

## Required Negative Evidence

1. Missing bearer at gateway returns 401.
2. Subject token with wrong issuer or audience is rejected.
3. Actor assertion with wrong audience is rejected as `invalid_client`.
4. Unknown target returns `invalid_target`.
5. Replayed actor token or DPoP proof fails closed.
6. Exchange failure denies the request and does not fall back to subject-token passthrough.
7. Resource server rejects a broad subject token where a scoped token is required.
8. Gateway/backend logs do not print raw bearer tokens, assertions, private keys,
   Authorization headers, raw DPoP proofs, or raw replay identifiers.

## Evidence Commands

Record commands and redacted output in an evidence file, then pass that file to
the release-readiness gate:

```bash
python3 scripts/release_readiness_gate.py --mode release \
  --terraform-plan-evidence ./evidence/terraform-plan.md \
  --kubernetes-e2e-evidence ./evidence/kubernetes-e2e.md \
  --real-tenant-evidence ./evidence/real-tenant-agentgateway-sts.md
```

The evidence file should contain decoded non-secret claims, status codes, `kid`,
issuer, audience, scope, expiration, token length, and safe fingerprints. It must
not contain raw credentials.

## Known Follow-Ups

- The canonical `gateway_exchange` single-token contract must stay aligned with
  the gateway implementation workstream.
- Managed TLS/credentialed Redis/Valkey proof remains required for shared-state
  production claims.
- The consolidated real-tenant acceptance evidence pack remains the release
  proof source for gateway-driven exchange.
- Docker, Terraform/Kubernetes, and TEE delivery evidence remain separate
  release-evidence lanes.
- Agentgateway implementation, route configuration, MCP protected-resource
  metadata, and backend scoped-token validation remain tracked in the
  agentgateway/MCP issues rather than in `sts-http`.
