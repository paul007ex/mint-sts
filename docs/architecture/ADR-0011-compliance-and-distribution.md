# ADR-0011: Compliance posture and distribution strategy

**Status:** Proposed
**Date:** 2026-06-14
**Deciders:** Paul Volosen

---

## Context

QuMint STS's protocol correctness is well covered: RFC conformance matrices exist for
RFC 8693 / 9449 / 7523 / 9068 / 8414 / 8725, supply-chain provenance is strong
(SPDX SBOM per artifact, sigstore build-provenance attestation, `cargo
audit`/`deny`/`vet`/`geiger`, pinned tool versions), and the codebase is
fail-closed with `#![forbid(unsafe_code)]` across all crates.

A readiness review (2026-06-14) surfaced two classes of gap that are *not* about
protocol correctness and that block enterprise / regulated adoption:

1. **Compliance frameworks are absent.** There is no Cloud Security Alliance
   (CSA) posture, no NIST control mapping, no FIPS-validated crypto module
   boundary, and no SOC 2 readiness artifact. QuMint STS uses FIPS-204 (ML-DSA) and
   FIPS-203 (ML-KEM) *algorithms* but not a CMVP-*validated* module.
2. **Distribution is incomplete and partly mis-tracked.** Distribution issues
   #35 (GHCR), #36 (Homebrew), #37 (crates.io) were closed as COMPLETED, but the
   implementation is not present in the repository (no registry push step, no
   formula file, all crates `publish = false`). PyPI (#166) is correctly open.
   README references a Homebrew tap and GHCR verify commands that the repo does
   not actually ship — a docs-vs-reality gap.

The user has chosen to pursue **all** compliance frameworks and **all**
distribution channels.

## Decision

Adopt a phased compliance-and-distribution program, tracked issue-first, and
honest about the difference between *aspiration*, *approved-algorithm*, and
*validated/audited* status.

### Compliance (in priority order)

1. **CSA CAIQ v4 self-assessment** (#195) — cheapest first signal; self-attested,
   submission-ready for STAR Level 1. Many CAIQ domains are N/A because QuMint STS is
   an STS, not a full SaaS.
2. **NIST SP 800-53 control mapping in OSCAL** (#196) — foundation for FedRAMP /
   agency sales. Controls may only be claimed for *implemented* features;
   therefore it is **gated on** the open security bugs that back those controls
   (audit trail #145, rate limiting #148, key-pin enforcement #156, etc.).
3. **FIPS-validated crypto path** (#197) — wire the `aws-lc-rs` `fips` feature as a
   build flag exposing a CMVP-validated module boundary. Documentation MUST state
   exactly what is validated vs merely approved-algorithm.
4. **SOC 2 Type I readiness document** (#198) — Trust Services Criteria gap matrix;
   the org-level audit is out of repo scope, the readiness doc is not.

### Distribution (all channels)

- **GHCR** — push signed, multi-arch images in release CI.
- **Homebrew** — ship/verify the `paul007ex/qumint-sts` tap formula referenced by README.
- **crates.io** — publish the public crates (revisit `publish = false`).
- **PyPI** — PyO3 + maturin bindings (#166).
- First action is reconciliation (#199): re-open or correct #35/#36/#37 so the
  tracker reflects reality, and align the README with what actually ships.

### Honesty principle (binding)

No compliance or distribution claim may appear in README, marketing, or
metadata until the corresponding artifact exists in-repo and is verifiable.
"FIPS algorithms" is not "FIPS validated." "Closed issue" is not "shipped
feature." This principle is the direct lesson of the #35/#36/#37 finding.

## Consequences

- Compliance docs live under `docs/compliance/` (CAIQ, OSCAL, SOC 2 readiness);
  ADRs remain under `docs/architecture/`.
- 800-53/OSCAL work is **blocked** until the security bugs that implement its
  controls land — sequencing matters, and claiming controls early would violate
  the honesty principle.
- Distribution work is **blocked on CI** (GitHub Actions billing); release
  artifacts cannot be produced or pushed until that is resolved.
- The repository is currently **private**; any public distribution (crates.io,
  PyPI, public GHCR) is also gated on the IP-ownership question being resolved.

## Readiness snapshot (2026-06-14, 1–10)

| Area | Score | Note |
|---|---|---|
| RFC conformance | 8 | matrices + source texts present |
| Supply-chain provenance | 8 | SBOM + attestation + audit tools |
| CI (build/test/clippy) | 7 | written; not executing (billing) |
| K8s / Terraform deploy | 7 | reference-grade, single-replica |
| Container (Docker) | 6 | Dockerfile yes; no published image |
| FIPS (PQC) | 4 | approved algorithms, not validated module |
| crates.io / GHCR / Homebrew | 0–2 | closed-but-unimplemented (#199) |
| PyPI | 1 | tracked, not started (#166) |
| NIST 800-53 / OSCAL | 1 | not started (#196) |
| CSA CAIQ | 0 | not started (#195) |
| SOC 2 | 0 | not started (#198) |
| CloudFormation | 0 | out of scope — Terraform is the IaC path |

## Related issues

#195 (CAIQ) · #196 (800-53/OSCAL) · #197 (FIPS) · #198 (SOC 2) ·
#199 (distribution reconciliation) · #166 (PyPI) · #35/#36/#37 (closed,
to reconcile) · #145 #148 #156 (controls that gate 800-53)
