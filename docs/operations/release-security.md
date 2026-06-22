# Release Security

This page records the current release-trust state. Local CLI archives carry SPDX
SBOMs and checksums. Hosted release assets are produced and attested by the
release workflow when GitHub Actions packaging jobs are available; #326 tracks
the current hosted-artifact billing block.

## Current Release Artifacts

| Artifact | Current state | Verification |
| --- | --- | --- |
| GitHub source archive | Shipped by GitHub tag | Verify tag and source review. |
| Hosted `mint-sts-cli` archive | Produced by `.github/workflows/release.yml` after a successful tag/workflow run; currently blocked by #326 until Actions billing/spending limits are fixed. | Download archive, SPDX SBOM, and `SHA256SUMS`; run checksum and attestation verification. |
| Local `mint-sts-cli` archive | Built by `scripts/package_release.sh` with `cargo --locked`; archive names must match the host target triple. | Run script and checksum verification locally; inspect generated SPDX SBOM. |
| Homebrew formula | Not shipped in this phase | Track as a release follow-up; do not treat archive publishing as Homebrew availability. |
| Docker lightweight image | Local build path only | `python3 scripts/check_docker_profiles.py`, `docker build`, and `scripts/docker_smoke.sh`. No GHCR publication claim. |
| crates.io packages | Out of scope | Workspace crates are `publish = false`. |

## Release Readiness Gate

The release-candidate source of truth is the timestamped evidence bundle created
by:

```bash
python3 scripts/release_readiness_gate.py --mode local
```

For release-candidate decisions, use release mode and attach the external proof
that the script cannot manufacture locally:

```bash
python3 scripts/release_readiness_gate.py --mode release \
  --terraform-plan-evidence ./evidence/terraform-plan.md \
  --kubernetes-e2e-evidence ./evidence/kubernetes-e2e.md \
  --real-tenant-evidence ./evidence/real-tenant-sts.md
```

The generated report records git SHA, dirty-worktree state, tool versions,
command logs, pass/fail/skipped gates, and artifact paths. Release mode fails
closed if a release-required gate is missing or skipped. Local mode may skip
external-system proof, but the report marks those skips as not release-ready.

## Release Trust Artifacts

| Requirement | Current implementation | Validation |
| --- | --- | --- |
| SBOM for CLI archives | `scripts/package_release.sh` calls `scripts/generate_release_sbom.py` and emits `dist/mint-sts-cli-*.spdx.json` beside each archive. | `shasum -a 256 -c dist/SHA256SUMS`; JSON parse/inspection of the SPDX document. |
| Runtime smoke during packaging | `scripts/package_release.sh` runs `mint-sts-cli smoke` and fails without runtime config unless `MINT_STS_PACKAGE_ALLOW_SMOKE_SKIP=true` is set for archive-only builds. | Provide runtime config for smoke evidence, or track the explicit skip separately from release readiness. |
| Provenance/attestation | `.github/workflows/release.yml` attests hosted release assets with GitHub artifact attestations after package jobs complete. | `gh attestation verify` against the repository and release workflow identity. |
| Artifact signing | Hosted attestations provide Sigstore-backed artifact identity and provenance for uploaded assets after the hosted workflow succeeds. | Verify attestations after downloading the release assets. |
| SBOM for container image | Roadmap until a registry publication path exists. | Verify image digest and SBOM digest together after image publication exists. |
| Container signing | Roadmap until a registry publication path exists. | Document `cosign verify` against the published image digest when GHCR or another registry is added. |

## Operator Verification Commands

Current checksums and SBOMs:

```bash
release_tag=v0.1.0
gh release download "$release_tag" \
  --repo paul007ex/mint-sts \
  --pattern 'mint-sts-cli-*.tar.gz' \
  --pattern 'mint-sts-cli-*.spdx.json' \
  --pattern SHA256SUMS
shasum -a 256 -c SHA256SUMS
for sbom in mint-sts-cli-*.spdx.json; do python3 -m json.tool "$sbom" >/dev/null; done
```

Hosted artifact attestations:

```bash
gh attestation verify mint-sts-cli-*.tar.gz \
  --repo paul007ex/mint-sts \
  --cert-identity-regex 'https://github.com/paul007ex/mint-sts/.github/workflows/release.yml@refs/tags/.*'
gh attestation verify mint-sts-cli-*.spdx.json \
  --repo paul007ex/mint-sts \
  --cert-identity-regex 'https://github.com/paul007ex/mint-sts/.github/workflows/release.yml@refs/tags/.*'
```

Local archives cannot prove hosted workflow identity. Use the checksum and SBOM for
local artifact integrity, and use hosted attestations for release provenance.

## Secret-Handling Rules

- Release workflows must not print bearer tokens, subject tokens, actor assertions,
  client assertions, private JWK members, DPoP proofs, Authorization headers, or real
  tenant secrets.
- Archive contents must not include generated secrets, local `.env` files, live-tenant
  credentials, private keys, or `dist/` leftovers.
- SBOM and provenance files are public artifacts and must contain package/build metadata
  only.

## Remaining Work

Container image SBOMs and container signing remain blocked on a real registry
publication path. The current Dockerfile is still a local build path, not a signed
published image.
