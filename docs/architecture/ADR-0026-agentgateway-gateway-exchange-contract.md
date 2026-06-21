# ADR-0026: Agentgateway gateway-exchange contract for QuMint STS

**Status:** Proposed
**Date:** 2026-06-21
**Deciders:** Paul Volosen (pending), codex review requested

**Tracked by:** [#290](https://github.com/paul007ex/qumint-sts/issues/290),
[#291](https://github.com/paul007ex/qumint-sts/issues/291),
[#293](https://github.com/paul007ex/qumint-sts/issues/293),
[#298](https://github.com/paul007ex/qumint-sts/issues/298)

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
3. `agentgateway` calls QuMint STS `POST /token` as the actor/client.
4. QuMint STS validates the subject token, actor assertion, target, scope,
   replay, revocation, DPoP/cnf, and signing policy.
5. QuMint STS returns a scoped downstream token preserving `sub` and carrying
   `act`.
6. `agentgateway` forwards only the scoped STS token to the backend.

The older `subject_passthrough` mode may exist for lab or legacy use, but it is
not the enterprise default.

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
client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
client_assertion=<agentgateway actor assertion>
```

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

## Fail-closed requirements

`agentgateway` must deny the request if:

- the inbound subject token is missing or invalid
- the route has no declared auth-artifact mode
- `subject_passthrough` and `gateway_exchange` are both configured
- QuMint STS returns an error
- QuMint STS returns no access token
- the STS call times out
- TLS validation fails
- actor/client assertion creation fails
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
