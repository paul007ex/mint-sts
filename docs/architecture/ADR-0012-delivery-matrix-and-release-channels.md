# ADR-0012: Delivery matrix and release channels

**Status:** Proposed  
**Date:** 2026-06-15  
**Deciders:** Paul Volosen

---

## Context

QuMint STS now has more than one legitimate delivery surface:

- a Rust CLI and release-archive path for operators
- a local Docker image path
- a Terraform/Kubernetes reference deployment
- an eventual container registry path
- an eventual Python packaging path
- an explicit question about Windows support

The current repository already contains pieces of this matrix:

- `README.md` documents local CLI usage, release archives, Docker, and tarball install
- `.github/workflows/release.yml` packages Linux and macOS archives
- `Dockerfile` provides a local container build path
- `deploy/terraform/kubernetes/` provides a reference Kubernetes deployment
- `docs/operations/cloud-roadmap.md` tracks KMS/HSM, shared replay/revocation
  state, and deploy work
- `docs/architecture/ADR-0011-compliance-and-distribution.md` covers compliance and broad distribution policy

What is missing is an explicit, audience-oriented decision about which delivery path is canonical for which user type, and which channels are deferred or follow-on work.

The risk is overclaiming. If docs say "supported" before a release artifact exists, or if one channel silently stands in for another, users will build the wrong operational model.

## Decision

Use a release matrix with one canonical path per audience, and keep every other path explicit about its scope.

### Canonical delivery matrix

| Audience / use case | Canonical path | Current state | Decision |
| --- | --- | --- | --- |
| Individual operator on macOS or Linux | Release tarball / local CLI | Shipped | Canonical now |
| Container operator | Local Docker build today; GHCR later | Partial | Local build now, registry later |
| Kubernetes / microservice operator | Terraform reference deployment | Shipped as reference | Canonical reference only |
| Windows user | Native package / zip if supported later | Not shipped | Deferred until Windows delivery is proven |
| Python consumer | PyO3/maturin wheel if supported later | Not shipped | Deferred until PyPI path is implemented |

### Rules for all channels

1. A channel is not "supported" until the artifact exists in-repo and is verifiable.
2. A channel may be documented as reference-only if it is honest about its limits.
3. A deferred channel must be called out as deferred, not implied.
4. A path-specific ADR must own the artifact shape, release proof, and scope limits for that path.

### Required companion ADRs

- CLI archives and install path
- Container image publication
- Kubernetes/Terraform reference deployment
- Windows support decision
- Python/PyPI packaging

## Consequences

- README and ops docs can point at the right release channel without mixing delivery models.
- Release and CI work can be split by audience instead of by repository convenience.
- A new path cannot be added by accident; it needs its own ADR and issue.
- The matrix makes the current repo honest: some paths are shipped, some are local-only, and some are deferred.

## Validation

This ADR is satisfied when each companion ADR exists and the repository docs map each audience to exactly one canonical path.

## Related work

- `docs/architecture/ADR-0011-compliance-and-distribution.md`
- issue #209
- issue #94
- issue #75
