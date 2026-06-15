# ADR-0013: CLI release archives for macOS and Linux

**Status:** Proposed  
**Date:** 2026-06-15  
**Deciders:** Paul Volosen

---

## Context

The current operator-friendly release path for QuMint STS is the Rust CLI.

The repository already has:

- `cargo run -p qumint-sts-cli -- serve`
- `scripts/package_release.sh`
- `docs/operations/release-security.md`
- hosted release packaging in `.github/workflows/release.yml`
- checksum and SPDX SBOM generation

This path is the simplest non-container delivery surface and should remain the default answer for macOS and Linux operators.

The current docs already show this shape in `README.md`, but the release model needs an explicit ADR so the channel does not get conflated with Docker, Kubernetes, PyPI, or Windows.

## Decision

Ship the CLI as signed release archives for macOS and Linux, with one installable binary and accompanying integrity metadata.

### Required artifact set

Each release must publish:

- a `qumint-sts` source tag
- a macOS archive
- a Linux archive
- `SHA256SUMS`
- SPDX SBOM material for each archive
- hosted attestations for the uploaded assets

### Required release behavior

1. The archive must contain the CLI binary and public documentation material only.
2. The release workflow must verify checksums before upload.
3. The workflow must attest the uploaded assets.
4. The install path in docs must remain a local CLI-first path, not a container or Python path.
5. Release docs must distinguish local archive integrity from hosted workflow provenance.

### Current scope

- macOS and Linux tarballs are in scope.
- Homebrew is not part of this ADR; it is a separate packaging question.
- GHCR is not part of this ADR; it is a container publication question.
- Windows is not part of this ADR.
- PyPI is not part of this ADR.

## Consequences

- Operators have a simple path that does not require containers, Python packaging, or a cluster.
- The release surface remains small and auditable.
- Release security stays tied to a single artifact shape.

## Validation

This ADR is satisfied when `scripts/package_release.sh` and the release workflow produce verifiable macOS and Linux CLI archives with checksums and SPDX SBOMs, and the README installation steps match those artifacts.

## Related work

- `README.md`
- `docs/operations/release-security.md`
- `.github/workflows/release.yml`
- issue #94
