# Cloud Deployment Roadmap

This page keeps the open cloud issues explicit so docs do not overclaim production
deployment features.

## Open Issues

| Issue | Status | Current product behavior | Done means |
| --- | --- | --- | --- |
| #43 KMS/HSM signer and key custody | Roadmap | File-backed RSA private JWK signer; experimental PQC feature gate is separate. | Provider SPI or concrete provider, public-key-only JWKS publication, no local fallback, tests for success/failure/rotation. |
| #261 shared state contract | Defined | `docs/architecture/shared-replay-backend.md` defines the backend-independent replay and revocation contract, including fail-closed behavior, privacy-safe keying, TTL rules, and readiness requirements. | Redis/Valkey implementation proves the contract across two logical replicas (#262). |
| #44 shared replay backend | Partially implemented | Memory replay remains correct only for single-process/local operation; file-backed replay is available with `STS_REPLAY_BACKEND=file` and `STS_REPLAY_DIR` on shared POSIX/RWX storage. | Production reference deployment requires a shared backend with fail-closed outage behavior and two-logical-replica replay tests. |
| #88 shared revocation backend | Partially implemented | Memory revocation remains correct only for single-process/local operation; file-backed revocation is available with `STS_REVOCATION_BACKEND=file` and `STS_REVOCATION_DIR` on shared POSIX/RWX storage. | Production reference deployment requires shared revocation with fail-closed outage behavior and fleet-wide revoke/introspect tests. |
| #262 Redis/Valkey shared state | Roadmap | No networked shared-state backend is shipped. | Redis-protocol replay and revocation backend, readiness gating, no memory fallback, secret-backed credentials, and cross-replica proof. |
| #42 Helm or Terraform reference deployment | Roadmap | Local Docker build and local smoke script. | Minimal deploy reference with mounted config/secrets, health guidance, TLS/ingress notes, and render/lint/smoke validation. |

## Dependency Order

1. Define and test KMS/HSM key-custody boundary (#43).
2. Harden and require shared replay/revocation backends for multi-replica correctness
   (#261/#262/#44/#88/#241).
3. Add Helm/Terraform reference once key custody and state backends are explicit enough
   to avoid teaching an unsafe deployment pattern (#42).

## Non-Claims

- The current Dockerfile is a local image build path, not a signed published image.
- The default memory replay/revocation caches do not protect across independent replicas.
- File-backed replay/revocation requires shared POSIX/RWX storage and durability
  hardening before it is a production HA claim.
- Redis/Valkey shared state is not shipped until #262 lands with readiness and
  cross-replica replay/revocation proof.
- The current signer loads local private key material; it is not a KMS/HSM custody path.
