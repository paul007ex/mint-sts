# ADR-0015: Kubernetes / Terraform reference deployment

**Status:** Proposed  
**Date:** 2026-06-15  
**Deciders:** Paul Volosen

---

## Context

The repository already contains a Terraform Kubernetes module under `deploy/terraform/kubernetes/` and raw Kubernetes manifests under `deploy/kubernetes/`.

The current module is intentionally conservative:

- `replicas = 1`
- secret material is mounted from Kubernetes secrets
- `STS_HTTP_ADDR` is set to `0.0.0.0:8888`
- readiness and liveness probes exist
- ingress TLS is expected at the cluster edge

The current docs correctly describe this as a reference deployment, not a production HA promise.

## Decision

Keep Kubernetes/Terraform as the honest reference deployment for microservice operators, and do not imply multi-replica safety until shared replay, shared revocation, and related safety controls are real.

### Required characteristics

1. `replicas` stays at `1` until shared replay and revocation are implemented and proven.
2. Secrets remain external to the image.
3. The module must show explicit runtime config injection.
4. Readiness and liveness checks must remain separate and meaningful.
5. Ingress TLS must be documented as the edge termination point.
6. The module should surface useful outputs for service name, ingress URL, and resource names when practical.

### Current scope

- Reference deployment is in scope now.
- Production HA claims are out of scope until shared replay, shared revocation,
  and rollout safety are implemented.
- Helm is separate from this ADR.
- Cloud-managed service offerings are separate from this ADR.

## Consequences

- Platform operators get a concrete baseline they can read and test.
- The repo does not overclaim multi-replica correctness.
- Terraform stays the IaC path for the current cloud story.

## Validation

This ADR is satisfied when the module validates cleanly, the docs describe it as reference-grade, and the module does not permit a misleading HA configuration.

## Related work

- `deploy/terraform/kubernetes/README.md`
- `deploy/terraform/kubernetes/main.tf`
- `deploy/terraform/kubernetes/variables.tf`
- `docs/operations/cloud-roadmap.md`
- issue #42
- issue #44
- issue #261
