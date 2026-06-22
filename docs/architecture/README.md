# Architecture Documentation

These pages describe the current Mint STS architecture and the boundaries that
must stay clear as the product evolves.

| Page | Status | Purpose |
| --- | --- | --- |
| [`current-architecture.md`](current-architecture.md) | Current | End-to-end runtime flow, crate ownership, HTTP/CLI surface, deployment shape, gateway boundary, and non-goals. |
| [`obo-packet-flows.md`](obo-packet-flows.md) | Current | Packet-level OAuth/OBO delegation and impersonation flows, including endpoint calls, token custody, DPoP, JWKS, replay, introspection, revocation, and claim-shape differences. |
| [`shared-replay-backend.md`](shared-replay-backend.md) | Current | Backend-independent replay/revocation state contract for single-process, file-backed, and Redis/Valkey-backed deployments. |
| [`kms-hsm-signer-spi.md`](kms-hsm-signer-spi.md) | Roadmap/current boundary | External signer provider boundary. Only the file-backed signer is implemented today. |

Architecture docs should describe implemented behavior separately from roadmap
work. If a page says a provider or deployment mode is shipped, it needs a code
path, test coverage, and release evidence to match.
