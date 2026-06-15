# ADR-0014: Container image and registry publication

**Status:** Proposed  
**Date:** 2026-06-15  
**Deciders:** Paul Volosen

---

## Context

The repository already has a `Dockerfile` and a local smoke script, which means the container story exists today as a local build path.

Current facts:

- the Dockerfile builds `qumint-sts-cli`
- the runtime image is non-root
- the image exposes port `8888`
- the container expects runtime configuration and secrets to be mounted
- `README.md` treats Docker as a local build path, not a published registry artifact
- `docs/operations/release-security.md` explicitly says GHCR is not yet shipped

The repo therefore has a valid container *build* path, but not a valid container *distribution* path.

## Decision

Keep the local Docker build path, and define GHCR publication as the canonical container delivery channel when registry publication is implemented.

### Required artifact set for a published image

- multi-arch image builds
- a pinned base-image policy
- release-tagged image names
- SBOM for the container artifact
- provenance / attestation for the published image
- clear digest-based verification instructions

### Required runtime behavior

1. The image must still run as a non-root user.
2. Runtime configuration and secrets must stay external to the image.
3. The image must not bake in tenant secrets, keys, or tokens.
4. The image must expose the same runtime port as the reference Kubernetes module and README examples.
5. The published image must not imply HA or multi-replica safety on its own.

### Current scope

- Local `docker build` / `docker run` remains in scope now.
- GHCR publication is the follow-on distribution channel.
- Kubernetes is not owned by this ADR except as a runtime consumer of the image.
- Windows container support is out of scope here.

## Consequences

- We keep a simple local container story for developers.
- We get a distinct publication lane for operators who prefer images.
- The registry path remains honest until the repo can attest and verify it.

## Validation

This ADR is satisfied when the repo can build and smoke-test the image locally and the release workflow can publish a signed, attestable, multi-arch container artifact to GHCR.

## Related work

- `Dockerfile`
- `README.md`
- `docs/operations/release-security.md`
- `.github/workflows/release.yml`
- issue #94
