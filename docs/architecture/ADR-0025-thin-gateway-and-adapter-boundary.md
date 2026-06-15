# ADR-0025: Thin gateway and adapter boundary

**Status:** Proposed
**Date:** 2026-06-15
**Deciders:** Paul Volosen (pending), codex review requested

**Tracked by:** [#238](https://github.com/paul007ex/qumint-sts/issues/238)

---

## Context

The current service surface in `qumint-sts` is being decomposed in the right
direction:

- `sts-core`, `sts-jose`, `sts-verify`, `sts-replay`, `sts-dpop`, and
  `sts-config` own reusable protocol logic
- `sts-http` is being trimmed toward a thin REST gateway
- `qumint-sts-cli` is the operator / rotation / smoke surface
- `ADR-0024` defines the broader adapter layer for resource-server validation,
  mTLS, and TEE/provider glue

The open question is what the actual gateway should be called and where it
belongs.

The answer should not be “move HTTP into common.” That would turn a tooling repo
into a service repo and blur ownership across the platform.

## Decision

Keep the gateway as a runtime façade, not as common tooling.

The working architecture is:

1. shared protocol logic stays in library crates
2. reusable consumer-facing glue lives in the adapter layer
3. the gateway stays thin and only handles transport concerns
4. cross-platform wrappers stay thin and call into the same core logic

The working name `QuGateway` is acceptable for that runtime façade if and when it
is extracted as its own product-facing layer. The name is a label for the
gateway role, not a license to move policy into the gateway.

## Gateway contract

The gateway owns:

- HTTP routing
- request parsing and response shaping
- transport-specific error mapping
- configuration loading for the service process
- binding the adapter layer to the chosen runtime

The gateway does not own:

- token exchange policy
- JOSE/JWK/JWKS logic
- replay policy
- mTLS/token composition rules
- TEE provider SPI
- release packaging
- platform tooling

Those live in the shared libraries, the adapter layer, or delivery-specific
repos.

## Adapter contract

The adapter layer defined by ADR-0024 is the stable boundary between the
gateway and the reusable protocol crates. It is where resource-server token
validation, mTLS principal mapping, and TEE/provider glue belong.

That gives us a clean architecture:

```text
protocol crates -> adapter layer -> gateway/runtime
```

The gateway may be HTTP today and some other transport tomorrow. The adapter
layer should remain transport-neutral.

## Cross-platform implication

If the gateway is ever packaged for Windows, macOS, Linux, or container images,
the platform-specific wrapper must stay thin. The platform wrapper can own
launch mechanics and file path conventions, but not policy.

## Consequences

- `sts-http` can keep shrinking toward a true gateway.
- `breachsafe-common` stays a tooling repo instead of becoming a runtime repo.
- `QuGateway` remains an architectural role, not a promise that the gateway
  implementation already exists as a separate product.
- The repo can expose crypto and validation as a service without mixing transport
  code into the protocol crates.

## Related work

- [ADR-0024: Platform adapter layer for resource-server validation, mTLS, TEE, and service facades](ADR-0024-platform-adapter-layer-resource-server-validation-mtls-tee.md)
- [ADR-0023: Detailed module-decomposition plan](ADR-0023-module-decomposition-detailed-plan.md)
- [ADR-0014: Container image and registry publication](ADR-0014-container-image-and-registry-publication.md)
- [ADR-0018: Delivery readiness scorecard by path](ADR-0018-delivery-readiness-scorecard.md)
- issue #238

