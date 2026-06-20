# Cloud Deployment Roadmap

This page keeps the open cloud issues explicit so docs do not overclaim production
deployment features.

## Open Issues

| Issue | Status | Current product behavior | Done means |
| --- | --- | --- | --- |
| #43 KMS/HSM signer and key custody | Roadmap | File-backed RSA private JWK signer; experimental PQC feature gate is separate. | Provider SPI or concrete provider, public-key-only JWKS publication, no local fallback, tests for success/failure/rotation. |
| #44 shared replay backend | Partially implemented | Memory replay remains the default and is correct only for single-process/local operation; file-backed replay is available with `STS_REPLAY_BACKEND=file` and `STS_REPLAY_DIR` on shared POSIX/RWX storage. | Production reference deployment requires shared replay for multi-replica operation, fail-closed outage behavior, durability hardening, and two-logical-replica replay tests. |
| #88 shared revocation backend | Partially implemented | Memory revocation remains the default; file-backed revocation is available with `STS_REVOCATION_BACKEND=file` and `STS_REVOCATION_DIR` on shared POSIX/RWX storage. | Production reference deployment requires shared revocation for multi-replica operation, durability hardening, and fleet-wide revoke/introspect tests. |
| #42 Helm or Terraform reference deployment | Roadmap | Local Docker build and local smoke script. | Minimal deploy reference with mounted config/secrets, health guidance, TLS/ingress notes, and render/lint/smoke validation. |

## Dependency Order

1. Define and test KMS/HSM key-custody boundary (#43).
2. Harden and require shared replay/revocation backends for multi-replica correctness
   (#44/#88/#241).
3. Add Helm/Terraform reference once key custody and state backends are explicit enough
   to avoid teaching an unsafe deployment pattern (#42).

## Non-Claims

- The current Dockerfile is a local image build path, not a signed published image.
- The default memory replay/revocation caches do not protect across independent replicas.
- File-backed replay/revocation requires shared POSIX/RWX storage and durability hardening
  before it is a production HA claim.
- The current signer loads local private key material; it is not a KMS/HSM custody path.
