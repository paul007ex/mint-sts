# Deployment References

This directory contains reference deployment assets for Mint STS.

| Directory | Status | Purpose |
| --- | --- | --- |
| [`kubernetes/`](kubernetes/) | Reference | Raw Kubernetes manifests for `mint-sts-cli serve`. Defaults to single replica and runtime-supplied config/secrets. |
| [`terraform/`](terraform/) | Reference | Terraform modules for Kubernetes deployment and validation. |

These assets are deployment references, not a blanket production-readiness claim.
Production evidence still needs configured tenant values, mounted secrets, live
health/readiness, release gate output, and shared replay/revocation proof when
multiple replicas are used.
