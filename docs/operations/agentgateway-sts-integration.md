# Agentgateway + QuMint STS Integration Runbook

This runbook defines the supported production integration contract for issue #290.
It keeps QuMint STS as the RFC 8693 token-exchange service and keeps MCP gateway
policy, protected-resource metadata, and resource-server UX outside `sts-http`.

## Supported Mode

The supported OSS path is **server-driven OBO**:

1. `agentgateway` authenticates the caller at the edge.
2. `agentgateway` routes MCP traffic and preserves the required bearer context to
   the owned MCP backend.
3. The MCP backend validates the subject token for its own door policy.
4. The MCP backend authenticates as the actor and calls QuMint STS `POST /token`.
5. QuMint STS returns a scoped delegated token with `sub` preserved and `act.sub`
   set to the actor.
6. The MCP backend uses that scoped token for downstream/resource work.

Gateway-driven token exchange is a separate enterprise/QuGateway integration mode.
Do not imply OSS `agentgateway` performs RFC 8693 exchange unless the deployed
gateway actually calls QuMint STS and injects only the scoped token.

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
  GW->>MCP: Forward MCP request with required bearer context
  MCP->>MCP: Validate subject token for backend door policy
  MCP->>STS: POST /token with subject_token + actor_token + target
  STS-->>MCP: Scoped access token, sub preserved, act.sub set
  MCP->>RS: Call downstream with scoped token
  RS-->>MCP: Resource result
  MCP-->>User: MCP tool result
```

ASCII view:

```text
user subject token
  -> agentgateway edge auth
  -> owned MCP backend validates subject token
  -> QuMint STS RFC 8693 exchange
  -> scoped token { iss=STS, sub=user, act.sub=actor, aud=target, scope=downscoped }
  -> downstream/resource call
```

## Boundary Contract

| Component | Owns | Must not own |
| --- | --- | --- |
| `agentgateway` | Edge authentication, routing, coarse policy, token/context propagation | QuMint STS claim shaping, replay state, STS signing keys |
| MCP backend | Backend door validation, actor identity, STS client call, downstream token use | Treating a broad subject token as the downstream scoped token |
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
| Reachable `/token` URL | HTTP route used by the backend or gateway to post the exchange request. In port-forwarded runs this may be loopback while `OBO_STS_ISSUER` stays public. |
| `EXPECTED_SUBJECT_AUD` | Subject-token audience accepted from the IdP. This is the broad platform/API audience, not the downstream resource audience. |
| `ACTOR_IDS` / `GATEWAY_ACTOR_ID` | Allowed actor identities. The actor assertion `iss`/`sub` and `kid` binding must resolve to an allowed actor. |
| `TARGET_POLICY_*` | Allowed downstream audiences and scopes. Unknown targets must fail `invalid_target`. |
| `STS_REPLAY_BACKEND` / `STS_REVOCATION_BACKEND` | Explicit backend selection. Multi-replica production proof requires shared state such as Redis/Valkey with TLS/credentials or another approved shared backend. |

Do not reuse a local port-forward URL as the actor assertion audience when the
configured issuer is public. That failure is expected to produce `invalid_client`
because assertion audience validation is a caller-authentication check.

## Required Positive Evidence

Use real tenant and endpoint evidence only. Do not use synthetic subject tokens
or fixture issuers for release readiness.

1. Gateway no-token request fails at the edge with 401.
2. Gateway request with a real subject token reaches MCP initialize/list/call.
3. Backend validates the same subject token and calls QuMint STS.
4. STS `/token` returns 200 for the delegated exchange.
5. Minted token verifies against `/jwks`.
6. Minted claims show:
   - `iss` equals `OBO_STS_ISSUER`
   - `sub` equals the subject user
   - `act.sub` equals the backend actor
   - `aud` equals exactly one downstream target
   - `scope` is downscoped to target policy
7. Backend/resource work succeeds with the scoped token.

## Required Negative Evidence

1. Missing bearer at gateway returns 401.
2. Subject token with wrong issuer or audience is rejected.
3. Actor assertion with wrong audience is rejected as `invalid_client`.
4. Unknown target returns `invalid_target`.
5. Replayed actor assertion or DPoP proof fails closed.
6. Resource server rejects a broad subject token where a scoped token is required.
7. Gateway/backend logs do not print raw bearer tokens, assertions, private keys,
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

- #265 tracks the observed OSS `agentgateway` upstream 401 after edge auth.
- #264 tracks the lab-side endpoint-vs-issuer audience split; the QuMint STS
  regression guard is already in the product repo.
- #279 tracks managed TLS/credentialed Redis/Valkey proof for shared state.
- #271/#243 track real Okta/MCP acceptance evidence.
- #250 tracks Docker, Terraform/Kubernetes, and TEE delivery evidence.
