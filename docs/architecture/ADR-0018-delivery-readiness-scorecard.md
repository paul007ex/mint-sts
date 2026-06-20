# ADR-0018: Delivery readiness scorecard by path

**Status:** Proposed  
**Date:** 2026-06-15  
**Deciders:** Paul Volosen

---

## Context

The repository now has explicit delivery ADRs for:

- CLI release archives
- container image publication
- Kubernetes / Terraform reference deployment
- Windows release support
- PyPI / PyO3 / maturin packaging

That is the right structure, but the remaining question is more operational:

**What exactly is missing for each path to be a 9/10 delivery path?**

This scorecard answers that question in concrete terms. The scores are not about product quality in the abstract. They are about whether a user can adopt the path without guessing, filling in gaps themselves, or reading docs that overstate the implementation.

## Scoring rubric

- **1-3**: mostly absent; no honest shipping path
- **4-6**: usable in a narrow or reference mode; still missing a major delivery piece
- **7-8**: real and usable; only one or two obvious gaps remain
- **9**: production-ready for the intended audience, with the main delivery contracts explicit, verified, and documented
- **10**: rare; generally means the path has both strong delivery and strong operational maturity, plus broad verification

## Scorecard

| Path | Current score | What exists now | What is missing to reach 9 |
| --- | ---: | --- | --- |
| macOS CLI tarball | 8 | Hosted archive, checksum, SPDX SBOM, attestation, CLI-first install docs, local archive packaging | First-class Homebrew formula or equivalent package-manager install path; CI verification that a clean macOS host can download, verify, and install the released archive; docs that show the release archive as the default, not a fallback |
| Linux CLI tarball | 8 | Same as macOS, with a release archive path and local packaging validation | Clean-host install verification on Linux; explicit architecture coverage for the archive artifacts; optional package-manager path if the product wants one, but not required for 9 |
| Docker local build | 6 | `Dockerfile`, non-root runtime, port 8888, local smoke script, runtime config mounted externally | Published registry image; multi-arch image build; image digest verification; SBOM/provenance for the image; docs that distinguish local build from published distribution |
| GHCR published image | 2 | Container build exists, but only locally | GHCR publish workflow, signed release images, attestations, SBOMs, multi-arch publish, `docker pull`/`cosign`/digest verification docs, image tags tied to release tags |
| Kubernetes / microservice reference | 6 | Terraform module, raw manifests, secret mounting, readiness/liveness probes, ingress TLS expectation, `replicas=1` guard | Shared replay and revocation backend; fail-closed multi-replica behavior; rollout strategy; topology spread / anti-affinity; PDB tuned to actual replica count; startup probe or equivalent stronger readiness gate; operator outputs; honest HA wording |
| Kubernetes / production HA | 2 | A reference deployment exists, but no HA safety proof | Shared replay and revocation state; replay/revoke tests across independent replicas; rollout safety; failure-mode documentation; multi-replica restore tests; no false claim that scaling is safe until the shared-state layer is proven |
| Windows support | 1 | No CI, no artifact, no packaging, no docs | Windows CI lane; native binary or zip artifact; shell-agnostic packaging steps; install verification on Windows; filesystem/path handling tests; platform-specific docs and support statement |
| PyPI / Python wrapper | 2 | Issue and ADR exist only; no package surface yet | `pyproject.toml`; PyO3 binding crate; maturin wheel build/publish workflow; typed Python exceptions; import tests; wheel matrix; clear statement that Python wraps Rust, not the reverse |
| TEE / enclave-backed deployment | 1 | No implementation or provider boundary | Provider SPI; attestation verification model; enclave key custody rules; integration tests; runtime docs; explicit supported-provider list; honest threat model and fallbacks |

## Implementation workstreams

The scorecard only becomes useful if each path has a concrete architecture workstream.
These are the current issue-backed workstreams:

| Path | Issue | Architecture boundary |
| --- | --- | --- |
| CLI archive install and verification proof | #218 | archive contents, install flow, provenance, and verification contract |
| GHCR container publication and image provenance | #219 | local build versus published image, runtime secrets, registry provenance |
| Kubernetes multi-replica correctness and shared-state safety | #223/#261 | single-replica reference mode versus shared-state multi-replica operation |
| Windows build, packaging, and CI support | #221 | Unix-first scripts versus Windows-supported delivery path |
| PyO3/maturin wrapper and Python packaging boundary | #220 | Rust core versus Python adapter layer |
| TEE/provider abstraction and attestation model | #222 | ordinary runtime versus attested key-custody provider |

## Detailed requirements to hit 9

### macOS CLI tarball

To reach 9, the macOS release path needs:

1. a clean release artifact that installs on a fresh macOS machine without repo state
2. a package-manager story, preferably Homebrew, or a clearly documented equivalent
3. a clean verification path:
   - checksum verification
   - attestation verification
   - smoke test
4. architecture coverage clearly stated for the artifact set
5. release docs that put tarball install first and package-manager install second

### Linux CLI tarball

To reach 9, the Linux release path needs:

1. a clean release artifact that installs on a fresh Linux machine without repo state
2. explicit artifact coverage by target architecture
3. a documented and testable install flow
4. checksum, SBOM, and attestation verification
5. a clean distinction between local archive integrity and hosted provenance

### Docker local build

To reach 9, the local Docker path would need:

1. a published registry image path
2. multi-arch builds
3. image signing or attestation
4. image SBOM publication
5. docs that explain what is configurable at runtime and what is baked into the image

### GHCR published image

To reach 9, the registry path needs:

1. a release workflow that builds and publishes images
2. release-tagged image names
3. digest-based verification instructions
4. provenance/attestation for each published image
5. a non-root runtime and a documented secret-mount model

### Kubernetes / microservice reference

To reach 9, the deployment path needs:

1. shared replay and revocation backends with fail-closed semantics
2. a rollout strategy that does not create transient split-brain behavior
3. anti-affinity or topology spread to keep replicas from co-locating
4. a sane PDB keyed to the actual replica strategy
5. a stronger readiness gate than “the pod is listening”
6. operator outputs that make service discovery and ingress easy

### Kubernetes / production HA

To reach 9, production HA needs:

1. the reference deployment hardening above
2. real multi-replica replay/revocation correctness proof
3. failure injection or restore tests for replay state
4. explicit key-custody policy if an external signer is used
5. documented scaling boundaries and rollback behavior

### Windows support

To reach 9, Windows support needs:

1. Windows CI
2. a Windows artifact
3. shell-independent release steps
4. path and file-mode semantics handled explicitly
5. install/verify docs that are actually runnable on Windows

### PyPI / Python wrapper

To reach 9, the Python path needs:

1. a thin wrapper over Rust core logic
2. `pyproject.toml` and maturin build configuration
3. wheel publishing workflow
4. typed exception mapping
5. import and smoke tests
6. a supported platform matrix that matches reality

### TEE / enclave-backed deployment

To reach 9, the TEE path needs:

1. a defined provider abstraction
2. attestation verification rules
3. key-custody boundaries
4. integration tests with a concrete provider
5. documentation of what problem the TEE solves that Docker/Kubernetes do not

## Consequences

- Each delivery path now has a concrete target, not just a label.
- “9/10” means something measurable instead of aesthetic.
- Product and release planning can attach work to the exact missing contract for a path.
- The repo can remain honest while still being ambitious.

## Related work

- `docs/architecture/ADR-0012-delivery-matrix-and-release-channels.md`
- `docs/architecture/ADR-0013-cli-release-archives.md`
- `docs/architecture/ADR-0014-container-image-and-registry-publication.md`
- `docs/architecture/ADR-0015-kubernetes-terraform-reference-deployment.md`
- `docs/architecture/ADR-0016-windows-release-support.md`
- `docs/architecture/ADR-0017-pypi-pyo3-maturin-bindings.md`
- issue #209
