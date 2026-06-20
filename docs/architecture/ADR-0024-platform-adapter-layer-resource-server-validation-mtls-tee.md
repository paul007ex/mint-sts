# ADR-0024: Platform adapter layer for resource-server validation, mTLS, TEE, and service facades

**Status:** Proposed
**Date:** 2026-06-15
**Deciders:** Paul Volosen (pending), codex review requested

**Tracked by:** [#238](https://github.com/paul007ex/qumint-sts/issues/238)

---

## Context

The current Rust STS architecture is already moving in the right direction:

- `sts-core` owns exchange policy and claim shaping
- `sts-jose`, `sts-verify`, `sts-dpop`, `sts-replay`, and `sts-config` own the reusable protocol mechanics
- `sts-http` is being reduced toward a thin HTTP gateway
- `qumint-sts-cli` is the operator / rotation / smoke / exchange / token-verification surface

That split is good, but it is not the whole product boundary we need.

There are now several adjacent consumer patterns we want to support without
dragging policy back into the HTTP layer:

1. a resource server that wants to validate inbound tokens as a library, not by
   shelling out to the STS
2. a microservice that wants mTLS plus token validation as a reusable adapter
   pattern
3. a TEE / enclave-backed key custody story with explicit provider and
   attestation rules
4. cross-platform service facades that stay thin and reuse the same core logic
   on macOS, Linux, Windows, Docker, and future wrappers

If those concerns are left inside `sts-http`, the service layer turns into a
policy dump. If they are copied into each platform path, the repo becomes a set
of forks with the same security rules implemented multiple ways.

The missing piece is a narrow adapter layer between the reusable protocol crates
and the delivery facades.

## Decision

Introduce a platform-adapter layer as a first-class architecture boundary.

This ADR does not create the code yet. It defines the shape of the layer so the
next refactors and delivery work have a stable target.

### Target shape

1. Keep the protocol crates as the reusable logic layer:
   - `sts-core`
   - `sts-jose`
   - `sts-verify`
   - `sts-replay`
   - `sts-dpop`
   - `sts-config`

2. Keep `sts-http` as a thin REST gateway only:
   - routing
   - request parsing
   - transport error mapping
   - HTTP response shaping
   - no reusable policy ownership

3. Add a platform adapter layer, provisionally named `sts-adapters`, for
   reusable consumer-facing integration logic.

4. Keep service facades thin:
   - `sts-http` for REST
   - `qumint-sts-cli` for operator flows
   - future wrappers for other platforms or runtimes

### What belongs in the adapter layer

The adapter layer owns reusable logic that sits between a consumer and the core
protocol crates:

- resource-server token validation helpers
- mTLS peer-context to principal/context mapping
- binding checks that combine token claims with transport identity
- TEE provider SPI and attestation verification glue
- consumer-side policy composition that is not HTTP-specific

This is the right place for a microservice-oriented validation surface if we
want services to validate inbound access tokens locally and consistently.

### What does not belong in the adapter layer

- `/token` issuance logic
- JWKS publication logic
- replay policy state
- transport routing
- CLI command dispatch
- release packaging
- Docker / Kubernetes / Windows / PyPI delivery mechanics

Those remain in their own crates or their own delivery ADRs.

## Resource-server validation model

If a downstream service wants to act as a resource server, it should be able to
import a reusable adapter instead of embedding STS logic directly.

The adapter contract should support:

1. verifying token signature and issuer
2. checking audience and scopes for the resource server
3. composing token validation with mTLS peer identity when the service uses it
4. returning a normalized principal / context object
5. keeping transport details out of the validation result

This lets a microservice use the same policy rules whether it is called through
HTTP, gRPC, or a future sidecar / library integration.

## TEE / enclave provider model

TEE support belongs in the adapter layer only if it is explicit about provider
boundaries.

The TEE side must define:

1. a provider SPI
2. attestation verification rules
3. key custody expectations
4. supported provider names
5. a fallback story when no provider is present

The repo must not claim generic enclave support without a concrete provider and
attestation path.

## Cross-platform pattern

Cross-platform support should follow the same rule:

- the shared logic stays in libraries
- the platform-specific wrapper stays thin
- the OS-specific delivery path does not own the protocol rules

That applies to macOS, Linux, Windows, Docker, and future wrappers the same way.

## Consequences

- The repo gets a stable place for reusable consumer integration logic.
- `sts-http` can stay focused on HTTP transport.
- Resource-server validation can be shared instead of duplicated.
- TEE support gets an explicit provider boundary instead of vague enclave
  language.
- Cross-platform delivery wrappers can stay thin.

The main tradeoff is that this adds one more architectural boundary that must be
kept honest. That is better than letting the service layer become the place
where every integration concern lands.

## Related work

- [ADR-0014: Container image and registry publication](ADR-0014-container-image-and-registry-publication.md)
- [ADR-0015: Kubernetes / Terraform reference deployment](ADR-0015-kubernetes-terraform-reference-deployment.md)
- [ADR-0017: PyPI / PyO3 / maturin bindings](ADR-0017-pypi-pyo3-maturin-bindings.md)
- [ADR-0018: Delivery readiness scorecard by path](ADR-0018-delivery-readiness-scorecard.md)
- [ADR-0023: Detailed module-decomposition plan](ADR-0023-module-decomposition-detailed-plan.md)
- issue #209
- issue #220
- issue #221
- issue #222
- issue #223
