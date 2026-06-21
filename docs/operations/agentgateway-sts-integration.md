# Agentgateway + QuMint STS Integration Runbook

This runbook defines the supported production integration contract for issue #290.
It keeps QuMint STS as the RFC 8693 token-exchange service and keeps MCP gateway
policy, protected-resource metadata, and resource-server UX outside `sts-http`.

## Supported Mode

The supported production mode is **`gateway_exchange`**:

1. `agentgateway` authenticates the caller at the edge.
2. `agentgateway` authorizes and routes the MCP request.
3. `agentgateway` authenticates to QuMint STS as the actor/client and calls
   QuMint STS `POST /token` using the existing RFC 8693 token-exchange endpoint.
4. QuMint STS validates the subject token, actor/client assertion, issuer,
   target, scope, replay, revocation, and DPoP/cnf requirements.
5. QuMint STS returns a scoped token with `sub` preserved and `act.sub` set to
   the gateway/backend actor.
6. `agentgateway` forwards exactly one downstream authorization artifact: the
   scoped STS-issued token. It must not forward the original subject bearer in
   this mode.

`subject_passthrough` / server-driven OBO is a non-default lab or legacy mode.
It is valid only when explicitly configured and evidenced. Do not use it as the
production acceptance path for #290/#291.

QuMint STS does not grow a `/gateway_exchange` route. `gateway_exchange` is a
gateway route behavior that consumes QuMint through the existing `POST /token`
surface.

## Flow

```mermaid
sequenceDiagram
  autonumber
  actor User as User
  participant GW as agentgateway
  participant MCP as MCP backend
  participant STS as QuMint STS
  participant RS as Resource server

  User->>GW: MCP initialize/list/call with Okta subject token
  GW->>GW: Validate issuer, audience, signature, expiry, policy
  GW->>STS: POST /token with subject_token + actor/client assertion + target
  STS-->>GW: Scoped access token, sub preserved, act.sub set
  GW->>MCP: Forward MCP request with scoped STS token only
  MCP->>MCP: Validate scoped token for backend/resource policy
  MCP->>RS: Call downstream with scoped token
  RS-->>MCP: Resource result
  MCP-->>User: MCP tool result
```

ASCII view:

```text
user subject token
  -> agentgateway edge auth
  -> QuMint STS RFC 8693 exchange
  -> scoped token { iss=STS, sub=user, act.sub=actor, aud=target, scope=downscoped }
  -> owned MCP backend validates scoped token
  -> downstream/resource call
```

## Boundary Contract

| Component | Owns | Must not own |
| --- | --- | --- |
| `agentgateway` | Edge authentication, routing, coarse policy, STS client call in `gateway_exchange`, single scoped-token forwarding | QuMint STS claim shaping, replay state, STS signing keys, forwarding both subject and scoped tokens |
| MCP backend | Scoped-token validation, backend/resource policy, downstream token use | Treating a broad subject token as the downstream scoped token |
| QuMint STS | RFC 8693 exchange, actor/client assertion validation, target/scope policy, `act`, signing, replay/revocation | RFC 9728 protected-resource metadata, MCP challenges, gateway UI |
| Resource server | Scoped token validation, audience/scope enforcement, optional introspection | Accepting broad subject tokens for scoped resource actions |

`sts-http` remains thin. Its public runtime surface is `/token`, `/jwks`,
authorization-server metadata, `/introspect`, `/revoke`, health/readiness,
OpenAPI, and optional metrics.

## Configuration Rules

The STS issuer is identity, not transport.

| Value | Rule |
| --- | --- |
| `OBO_STS_ISSUER` | Public STS issuer and metadata identity. Actor/client assertion `aud` must identify this issuer or the configured token endpoint accepted by policy. |
| Reachable `/token` URL | HTTP route used by the gateway to post the exchange request. In port-forwarded runs this may be loopback while `OBO_STS_ISSUER` stays public. |
| `EXPECTED_SUBJECT_AUD` | Subject-token audience accepted from the IdP. This is the broad platform/API audience, not the downstream resource audience. |
| `ACTOR_IDS` / `GATEWAY_ACTOR_ID` | Allowed actor identities. The actor assertion `iss`/`sub` and `kid` binding must resolve to an allowed actor. |
| `TARGET_POLICY_*` | Allowed downstream audiences, scopes, and optional target-specific `allowed_actors` / `allowed_clients`. Unknown targets or wrong actor/client-to-target bindings must fail `invalid_target`. |
| `STS_REPLAY_BACKEND` / `STS_REVOCATION_BACKEND` | Explicit backend selection. Multi-replica production proof requires shared state such as Redis/Valkey with TLS/credentials or another approved shared backend. |

Do not reuse a local port-forward URL as the actor assertion audience when the
configured issuer is public. That failure is expected to produce `invalid_client`
because assertion audience validation is a caller-authentication check.

## Required Positive Evidence

Use real tenant and endpoint evidence only. Do not use synthetic subject tokens
or fixture issuers for release readiness.

1. Gateway no-token request fails at the edge with 401.
2. Gateway request with a real subject token is accepted by edge auth.
3. Gateway calls QuMint STS `POST /token` and receives a scoped token.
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

## Required Negative Evidence

1. Missing bearer at gateway returns 401.
2. Subject token with wrong issuer or audience is rejected.
3. Actor assertion with wrong audience is rejected as `invalid_client`.
4. Unknown target returns `invalid_target`.
5. Replayed actor assertion or DPoP proof fails closed.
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

## Known Blockers

- #291 tracks the canonical `gateway_exchange` single-token contract.
- #265 tracks the observed OSS `agentgateway` upstream 401 after edge auth in
  the older passthrough/server-driven path.
- #264 tracks the lab-side endpoint-vs-issuer audience split; the QuMint STS
  regression guard is already in the product repo.
- #279 tracks managed TLS/credentialed Redis/Valkey proof for shared state.
- #271/#243 track real Okta/MCP acceptance evidence.
- #250 tracks Docker, Terraform/Kubernetes, and TEE delivery evidence.
