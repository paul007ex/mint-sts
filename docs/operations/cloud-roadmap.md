# Cloud Deployment Roadmap

This page keeps the open cloud issues explicit so docs do not overclaim production
deployment features.

## Open Issues

| Issue | Status | Current product behavior | Done means |
| --- | --- | --- | --- |
| #43 KMS/HSM signer and key custody | Roadmap | File-backed RSA private JWK signer. | Provider SPI or concrete provider, public-key-only JWKS publication, no local fallback, tests for success/failure/rotation. |
| #261 shared state contract | Defined | `docs/architecture/shared-replay-backend.md` defines the backend-independent replay and revocation contract, including fail-closed behavior, privacy-safe keying, TTL rules, and readiness requirements. | Redis/Valkey implementation proves the contract across two logical replicas (#262). |
| #44 shared replay backend | Implemented for memory, file, and feature-gated Redis/Valkey | Memory replay remains correct only for single-process/local operation; file-backed replay is available with `STS_REPLAY_BACKEND=file` and `STS_REPLAY_DIR` on shared POSIX/RWX storage; Redis/Valkey replay is available only in binaries built with `redis-state`. | Production proof still requires the target environment's managed Redis or Valkey endpoint evidence. |
| #88 shared revocation backend | Implemented for memory, file, and feature-gated Redis/Valkey | Memory revocation remains correct only for single-process/local operation; file-backed revocation is available with `STS_REVOCATION_BACKEND=file` and `STS_REVOCATION_DIR`; Redis/Valkey revocation is available only in binaries built with `redis-state`. | Production proof still requires the target environment's managed Redis or Valkey endpoint evidence. |
| #262 Redis/Valkey shared state | Implemented, feature-gated | Redis-protocol replay and revocation backend, readiness gating, fail-closed startup for lightweight binaries, secret-backed credentials, private CA/mTLS file support, and cross-replica proof are implemented. | Managed Redis/Valkey proof for the target environment remains tracked separately from the local TLS fixture. |
| #42 Terraform/Kubernetes reference deployment | Implemented as reference deployment | Raw Kubernetes manifests and Terraform Kubernetes module provide mounted config/secrets, probes, rollout guardrails, Redis/Valkey options, and static validation. | Production proof still requires environment-specific plan/apply evidence, real tenant configuration, and failure-domain HA evidence when HA is claimed. |

## Dependency Order

1. Define and test KMS/HSM key-custody boundary (#43).
2. Harden and require shared replay/revocation backends for multi-replica correctness
   (#261/#262/#44/#88/#241).
3. Keep the Terraform/Kubernetes reference evidence current as state backends,
   key custody, and deployment claims evolve (#42/#223/#250).

## Non-Claims

- The current Dockerfile is a local image build path, not a signed published image.
- The default memory replay/revocation caches do not protect across independent replicas.
- File-backed replay/revocation requires shared POSIX/RWX storage and durability
  hardening before it is a production HA claim.
- Redis/Valkey shared state is shipped only in `redis-state` builds. The default
  lightweight binary and image intentionally omit Redis/Valkey dependencies.
- Managed Redis or Valkey endpoint proof remains separate from local disposable
  Redis validation. The local fixture can prove TLS, private CA, mTLS, password,
  replay, and revocation behavior, but it is not a substitute for target-cloud
  managed-service evidence.
- The current signer loads local private key material; it is not a KMS/HSM custody path.
