# ADR-0026: Agentgateway gateway-exchange contract for QuMint STS

**Status:** Proposed
**Date:** 2026-06-21
**Deciders:** Paul Volosen (pending), codex review requested

**Tracked by:** [#290](https://github.com/paul007ex/qumint-sts/issues/290),
[#291](https://github.com/paul007ex/qumint-sts/issues/291),
[#293](https://github.com/paul007ex/qumint-sts/issues/293),
[#298](https://github.com/paul007ex/qumint-sts/issues/298),
[#316](https://github.com/paul007ex/qumint-sts/issues/316)

---

## Context

QuMint STS is the thin RFC 8693 token-exchange service. It owns token exchange,
claim shaping, issuer validation, replay and revocation policy, signing, JWKS,
and delegation correctness.

`agentgateway` is the MCP/A2A gateway. It owns edge authentication, route
selection, backend policy, MCP authorization, and forwarding behavior.

The production enterprise pattern is `gateway_exchange`:

1. `agentgateway` validates the inbound caller token.
2. `agentgateway` authorizes the MCP or backend route.
3. `agentgateway` calls QuMint STS `POST /token` with the validated subject
   token, a trusted gateway-issued actor token, and separate client
   authentication when policy requires it.
4. QuMint STS validates the subject token, actor token, client authentication,
   target, scope, replay, revocation, DPoP/cnf, and signing policy.
5. QuMint STS returns a scoped downstream token preserving `sub` and carrying
   `act`.
6. `agentgateway` forwards only the scoped STS token to the backend.

The older `subject_passthrough` mode may exist only for explicitly scoped lab or
legacy compatibility work. It is not the enterprise default and does not count
as production acceptance evidence.

ADR-0025 already keeps `sts-http` thin. The operations runbook already defines
the `gateway_exchange` flow. The remaining architecture concern is making the
cross-repo contract explicit without pulling gateway behavior into QuMint STS.

## Decision

`gateway_exchange` is a gateway behavior, not a QuMint STS API.

QuMint STS will continue to expose the standards-based RFC 8693 `POST /token`
endpoint. It will not vendor, fork, or embed `agentgateway` code.

The implementation hook should live in the gateway layer as an upstream-neutral
backend authentication mode, for example `oauthTokenExchange` or an equivalent
route/backend policy. QuMint STS is one compatible STS implementation behind
that generic OAuth token-exchange contract.

QuMint STS keeps a mirror of the contract in this repo because the STS
acceptance criteria, issue queue, evidence pack, and release gates depend on it.

## Wire contract

`agentgateway` sends QuMint STS:

```http
POST /token
Content-Type: application/x-www-form-urlencoded
```

With RFC 8693 parameters:

```text
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
subject_token=<validated inbound subject token>
subject_token_type=urn:ietf:params:oauth:token-type:access_token
requested_token_type=urn:ietf:params:oauth:token-type:access_token
audience=<backend audience>
scope=<allowed downstream scope>
actor_token=<trusted gateway-issued actor assertion>
actor_token_type=urn:ietf:params:oauth:token-type:jwt
```

When `CLIENT_AUTH_POLICY=private_key_jwt_required` or equivalent enterprise
client authentication policy is enabled, the gateway also sends OAuth client
authentication as a separate assertion:

```text
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<gateway OAuth client assertion>
```

The `actor_token` and `client_assertion` have different jobs. The actor token
identifies the delegated actor that will appear in `act`; the client assertion
authenticates the gateway client to the STS token endpoint. Implementations must
not put the actor assertion in the `client_assertion` field.

QuMint STS returns an RFC 8693 token response:

```json
{
  "access_token": "...",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 300,
  "scope": "..."
}
```

`agentgateway` then removes the original subject bearer token and forwards
exactly one downstream authorization artifact:

```http
Authorization: Bearer <scoped_sts_token>
```

## MCP protected-resource metadata

RFC 9728 protected-resource metadata and the related `WWW-Authenticate`
challenge are required for MCP client discovery, but they are not part of the
STS token-exchange API.

In the MCP client-facing flow:

1. The MCP client calls an MCP resource without a usable bearer token.
2. `agentgateway` returns `401` with a `WWW-Authenticate` challenge containing a
   `resource_metadata` URL.
3. The MCP client fetches
   `/.well-known/oauth-protected-resource/<server>/mcp`.
4. The metadata tells the client which authorization server and scopes apply.
5. The MCP client obtains or presents a subject token for the MCP resource.
6. `agentgateway` validates that subject token and then performs
   `gateway_exchange` before forwarding to the backend.

Example challenge:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer resource_metadata="https://gateway.example/.well-known/oauth-protected-resource/weather/mcp"
```

Example metadata:

```json
{
  "resource": "https://gateway.example/weather/mcp",
  "authorization_servers": ["https://idp.example/oauth2/default"],
  "mcp_protocol_version": "2025-06-18",
  "resource_type": "mcp-server",
  "bearer_methods_supported": ["header"],
  "scopes_supported": ["openid", "profile", "email"]
}
```

Protected-resource metadata belongs at the MCP client-facing gateway boundary.
QuMint STS must not expose MCP protected-resource metadata routes. QuMint STS
continues to expose authorization-server/token-service metadata for itself, and
`agentgateway` owns the MCP resource metadata that points clients at the proper
authorization server.

`kgateway` or any edge proxy in front of `agentgateway` must route both the MCP
resource paths and the metadata paths:

```text
/<server>/mcp
/.well-known/oauth-protected-resource/<server>/mcp
/.well-known/oauth-authorization-server/<server>/mcp
```

If the metadata paths are not routed, standards-compliant MCP clients cannot
discover how to authenticate even if the backend MCP route itself is reachable.

## FastMCP reference-server impact

FastMCP reference servers must be designed as production resource servers by
default. `agentgateway` is the protected resource from the MCP client's
perspective. It validates the user token, serves the protected-resource
metadata, calls QuMint STS, strips the original subject token, and forwards only
the scoped QuMint token to FastMCP.

```text
MCP client
  -> agentgateway validates user token and serves RFC 9728 metadata
  -> agentgateway calls QuMint STS /token
  -> FastMCP receives only scoped QuMint token
  -> FastMCP validates QuMint issuer/JWKS/audience/scope/act
```

In gateway-driven mode, the FastMCP reference server should validate the
scoped QuMint token, not the broad IdP subject token. Required checks:

- `iss` is the QuMint STS issuer
- signature verifies against QuMint JWKS
- `aud` equals the server audience, such as `api://weather-mcp`
- `scope` authorizes the requested tool
- `sub` is present and represents the user
- `act.sub` is present and identifies the gateway or allowed actor
- the broad original user token is rejected on the backend path

The older server-driven OBO pattern is a compatibility exception only. In that
pattern FastMCP validates the broad user token, serves RFC 9728 metadata, and
calls QuMint STS itself. It is useful for isolated labs or deployments without a
token-exchange gateway, but the broad subject token reaches the trusted MCP
server. It must not be used as the production architecture or release-readiness
proof.

## Fail-closed requirements

`agentgateway` must deny the request if:

- the inbound subject token is missing or invalid
- the route has no declared auth-artifact mode
- `subject_passthrough` and `gateway_exchange` are both configured
- QuMint STS returns an error
- QuMint STS returns no access token
- the STS call times out
- TLS validation fails
- actor-token or client-auth assertion creation fails
- downstream token insertion fails

`agentgateway` must never silently fall back from `gateway_exchange` to
`subject_passthrough`.

## Logging requirements

Neither `agentgateway` nor QuMint STS may log:

- raw bearer tokens
- subject tokens
- actor assertions
- client assertions
- private keys
- replay identifiers
- authorization headers

Evidence may include redacted token hashes, issuer, audience, scope, route ID,
backend ID, decision outcome, and correlation ID.

## QuMint STS boundary

QuMint STS owns:

- RFC 8693 validation
- subject and actor claim semantics
- `sub` preservation
- `act` claim construction
- audience, resource, and scope policy
- replay and revocation enforcement
- DPoP/cnf validation when enabled
- signing and JWKS publication
- STS error mapping

QuMint STS does not own:

- MCP route selection
- MCP challenge generation
- RFC 9728 protected-resource metadata
- `agentgateway` UI
- backend routing
- gateway-side token forwarding
- `/gateway_exchange`

## Gateway boundary

The gateway owns:

- inbound edge authentication
- route and backend policy selection
- MCP authorization
- extracting the validated subject token
- calling the configured STS
- replacing the original token with the scoped STS token
- fail-closed enforcement
- redacted gateway evidence

The gateway does not own:

- QuMint STS claim shaping
- QuMint STS signing keys
- QuMint STS replay state
- QuMint STS issuer trust policy
- QuMint STS token-exchange policy internals

## QuMint implementation impact

No new QuMint STS endpoint is required.

The QuMint-side implementation obligations are:

- keep `POST /token` compliant with RFC 8693
- keep `/gateway_exchange` absent from `sts-http`
- keep OpenAPI output free of gateway-owned routes
- keep backend profile docs and tests aligned with this contract
- keep release evidence tied to the single-token invariant

The existing `sts-http` contract test
`gateway_resource_routes_are_absent_from_thin_sts_http` already guards the
route boundary by probing `/gateway_exchange`, MCP routes, and RFC 9728
protected-resource routes.

## Rejected alternatives

### Add `/gateway_exchange` to QuMint STS

Rejected. That would turn QuMint STS into a gateway and violate ADR-0025.

### Keep subject passthrough as the enterprise default

Rejected. It forwards a broad caller token to downstream systems and weakens
least-privilege delegation.

### Implement this only as an external sidecar

Rejected as the final architecture. A sidecar may be useful for a lab, but the
durable pattern belongs in gateway backend authentication.

### Make the gateway behavior QuMint-specific

Rejected. The gateway feature should be generic OAuth token exchange. QuMint STS
should be one standards-compatible provider.

## Consequences

Positive:

- keeps QuMint STS small and protocol-focused
- keeps gateway behavior at the gateway boundary
- creates a reusable upstream-neutral OAuth token-exchange pattern
- prevents mixed-token forwarding
- supports FastMCP, Databricks MCP, ServiceNow MCP, and future MCP backends
- aligns with RFC 8693 and MCP gateway security requirements

Costs:

- requires cross-repo implementation
- requires gateway config/schema work outside QuMint STS
- requires live integration evidence
- requires careful redaction and fail-closed tests

## Acceptance criteria

- QuMint STS still has no `/gateway_exchange` route.
- QuMint STS `POST /token` handles exchange using existing RFC 8693 behavior.
- Gateway configuration has an explicit token-exchange auth-artifact mode.
- Gateway configuration cannot ambiguously enable passthrough and exchange
  together.
- Gateway exchange failure denies the request.
- The original subject bearer token is not forwarded downstream.
- The downstream backend receives only the scoped STS token.
- Tests cover success, STS error, timeout, missing subject token, invalid
  config, and token leakage prevention.
- Live lab evidence proves FastMCP behind the gateway using QuMint-issued scoped
  tokens.
- Compliance evidence maps to MCP Chapter 10 gateway security requirements.

## Related work

- [ADR-0025: Thin gateway and adapter boundary](ADR-0025-thin-gateway-and-adapter-boundary.md)
- [Agentgateway + QuMint STS integration runbook](../operations/agentgateway-sts-integration.md)
- [Product surface reference](../reference/product-surface.md)
- [Rust v2 contract ledger](../requirements/rust-v2-contract-ledger.md)
