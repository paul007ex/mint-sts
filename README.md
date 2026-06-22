# Mint Secure Token Service (STS)

**Production-grade OAuth 2.0 Security Token Service for RFC 8693 token exchange**

[![Rust](https://img.shields.io/badge/Rust-2024-f74c00?logo=rust&logoColor=white)](Cargo.toml)
[![RFC 8693](https://img.shields.io/badge/RFC-8693%20Token%20Exchange-2f80ed)](docs/conformance/rfc8693-token-exchange-matrix.csv)
[![DPoP](https://img.shields.io/badge/RFC-9449%20DPoP-7b61ff)](crates/sts-dpop)
[![JOSE](https://img.shields.io/badge/JOSE-JWK%20%7C%20JWKS%20%7C%20JWS-0f766e)](crates/sts-jose)
[![PQC](https://img.shields.io/badge/PQC-ML--DSA%20feature--gated-8b5cf6)](#signing-profiles)
[![License](https://img.shields.io/badge/license-Elastic%202.0-111827)](LICENSE)

Mint Secure Token Service (STS) mints narrowed, scoped on-behalf-of tokens with the RFC 8693 `act`
delegation claim. It is intentionally small at runtime: the HTTP crate exposes
the STS token lifecycle, while gateway, MCP protected-resource, and application
authorization concerns stay outside the STS boundary.

<table>
  <tr>
    <td><strong>Core use case</strong></td>
    <td>Exchange a broad subject token plus an authorized actor/client context for a scoped downstream access token.</td>
  </tr>
  <tr>
    <td><strong>Security posture</strong></td>
    <td>Fail-closed bootstrap, explicit signing policy, replay controls, DPoP holder binding, private_key_jwt client auth, and no hidden development defaults for production keys.</td>
  </tr>
  <tr>
    <td><strong>Crypto profiles</strong></td>
    <td>Default lightweight RS256. Optional post-quantum ML-DSA via <code>--features pqc</code>; never pulled into the default build silently.</td>
  </tr>
</table>

> [!NOTE]
> **What ships now:** Rust workspace, CLI, HTTP STS runtime, Docker local
> build, Kubernetes/Terraform references, RFC conformance matrix,
> release-readiness gate, and source-available distribution.

> [!IMPORTANT]
> **Quantum profile:** classical RS256 is the default. ML-DSA signing, AKP
> JWKS publication, and PQC preflight are feature-gated so operators choose the
> heavier crypto profile explicitly.

## Token Exchange Flow

```mermaid
sequenceDiagram
    autonumber
    participant User as Subject / User
    participant Actor as Actor / Agent
    participant GW as Gateway
    participant STS as Mint Secure Token Service (STS)
    participant RS as Resource Server

    User->>GW: Authenticated subject token
    Actor->>GW: Actor/client assertion + requested target
    GW->>STS: RFC 8693 /token exchange
    STS->>STS: Validate issuer, audience, actor, gates, replay, DPoP
    STS-->>GW: Scoped access token with sub + act + aud + cnf
    GW->>RS: Call with narrowed STS-issued token
    RS->>STS: Optional introspection / revocation check
```

## Language and Delivery Matrix

| Surface | Status | Notes |
|---|---:|---|
| Rust library crates | Current | Core implementation split across `sts-*` crates. |
| Rust CLI | Current | `mint-sts-cli` supports serve, smoke, exchange, key/JWKS inspection, rotation, and PQC preflight. |
| HTTP STS | Current | `/token`, `/jwks`, discovery, `/introspect`, `/revoke`, health/readiness, OpenAPI, optional metrics. |
| Docker | Current local path | Local image build and smoke test are supported; GHCR publication is a release follow-up. |
| Kubernetes | Reference | Raw manifests and Terraform Kubernetes module are included for validation and deployment proof. |
| Python | Future binding path | PyPI/PyO3 bindings are intentionally out of scope until API stability is ready. |
| Homebrew / crates.io | Future release path | Not claimed for this phase. |

## Workspace shape

- `sts-core` - token exchange policy, claims, and request/response contract
- `sts-dpop` - RFC 9449 DPoP proof validation and holder-key binding
- `sts-jose` - JOSE/JWK/JWKS, signing, and algorithm/backend selection
- `sts-verify` - trust anchors, issuer verification, client/actor assertion checks
- `sts-replay` - jti replay state and sender-constraining replay keys
- `sts-config` - configuration and bootstrap
- `sts-http` - `/token`, `/introspect`, `/revoke`, `/jwks`, authorization-server discovery, health/readiness, optional metrics, and error mapping
- `mint-sts-cli` - rotation, smoke, RFC 8693 exchange, token verification, and ops helpers

## Compatibility Rule

The Rust implementation is validated by contract tests for endpoint behavior,
claim shape, and failure classes. The implementation keeps protocol logic,
signing, replay state, verification, and HTTP transport in explicit crates so
security-sensitive behavior is reviewable instead of hidden in transport glue.

## Documentation Map

- [Rust product surface](docs/reference/product-surface.md) maps endpoints, claims,
  config, errors, and Python-oracle reference docs to current Rust behavior.
- [Current architecture](docs/architecture/current-architecture.md) gives a
  detailed STS orientation: product boundary, runtime flow, crate ownership,
  signing profiles, and gateway/MCP integration boundaries.
- [Okta, OBO, and MCP integration notes](docs/explanation/okta-mcp-obo-plan.md) separate
  OIDC login, Okta-documented OBO, and Rust token exchange.
- [OBO lab contract coverage](docs/requirements/obo-lab-contract-coverage.md)
  classifies scenario-level lab tests against Rust contract coverage.
- [Production runbook](docs/operations/production-runbook.md) covers startup checks,
  alerts, rotation, incident response, and deployment evidence.
- [Release security](docs/operations/release-security.md) records current checksum
  verification and the remaining SBOM/provenance/signing work.
- [Cloud deployment roadmap](docs/operations/cloud-roadmap.md) keeps KMS/HSM, shared
  replay, and Helm/Terraform work explicit instead of overclaiming it.
- [Security policy](SECURITY.md) explains private vulnerability reporting,
  supported versions, and strict supply-chain gates.
- [Contributing guide](CONTRIBUTING.md), [Code of Conduct](CODE_OF_CONDUCT.md),
  [Changelog](CHANGELOG.md), and [License](LICENSE) define the public project
  hygiene and source-available terms.

## Runtime bootstrap

`mint-sts-cli` now exposes the Rust HTTP runtime boundary:

```bash
cargo run -p mint-sts-cli -- bootstrap-check
cargo run -p mint-sts-cli -- serve
```

`bootstrap-check` loads runtime config, the STS signing key, IdP/actor/client
JWKS, and replay policy, then exits before binding a socket. `serve` performs the
same checks and starts the Axum server only after they pass.

Required environment includes `IDP_ISSUER` or `OKTA_ISSUER`,
`EXPECTED_SUBJECT_AUD`, `ACTOR_IDS` or `GATEWAY_ACTOR_ID`,
`OBO_STS_KEY_FILE`, `ACTOR_JWKS_FILE`, and either `IDP_JWKS_FILE` or
`IDP_JWKS_URI`/OIDC discovery. The signing profile is explicit runtime
configuration, not a hidden source default. The classical profile uses an RSA
private JWK or PEM signing key with `STS_SIGNING_ALG=RS256`,
`STS_PQC_PREFERRED=false`, and `STS_ALLOW_NON_PQC=true`. The PQC profile
requires a PQC-enabled build, an RFC 9964 AKP ML-DSA private JWK, and
`STS_SIGNING_ALG=ML-DSA-65` or another supported ML-DSA algorithm. `STS_HTTP_ADDR`
defaults to `127.0.0.1:8888`.

## Install and package locally

For Rust users, run the CLI directly from source:

```bash
cargo run -p mint-sts-cli -- --help
```

After runtime configuration is present, run startup checks or the server:

```bash
cargo run -p mint-sts-cli -- bootstrap-check
cargo run -p mint-sts-cli -- serve
```

To build an installable local archive without hosted GitHub Actions:

```bash
scripts/package_release.sh
shasum -a 256 -c dist/SHA256SUMS
for sbom in dist/mint-sts-cli-*.spdx.json; do python3 -m json.tool "$sbom" >/dev/null; done
tar -tzf dist/mint-sts-cli-*-*.tar.gz
```

Install the binary from the archive:

```bash
mkdir -p ~/.local/bin
tar -xzf dist/mint-sts-cli-*-*.tar.gz -C /tmp
install -m 0755 /tmp/mint-sts-cli-*-*/mint-sts-cli ~/.local/bin/mint-sts-cli
mint-sts-cli --help
```

The local archive contains the `mint-sts-cli` binary plus public README/LICENSE material
when present. It does not include generated keys, tokens, environment files, or
runtime policy files. `dist/` is ignored by git.

Tagged releases publish hosted `mint-sts-cli` archives to GitHub Releases after the
release workflow succeeds. Verify downloaded archives before installing:

```bash
release_tag=v0.1.0
gh release download "$release_tag" \
  --repo paul007ex/mint-sts \
  --pattern 'mint-sts-cli-*.tar.gz' \
  --pattern 'mint-sts-cli-*.spdx.json' \
  --pattern SHA256SUMS
shasum -a 256 -c SHA256SUMS
gh attestation verify mint-sts-cli-*.tar.gz \
  --repo paul007ex/mint-sts \
  --cert-identity-regex 'https://github.com/paul007ex/mint-sts/.github/workflows/release.yml@refs/tags/.*'
gh attestation verify mint-sts-cli-*.spdx.json \
  --repo paul007ex/mint-sts \
  --cert-identity-regex 'https://github.com/paul007ex/mint-sts/.github/workflows/release.yml@refs/tags/.*'
```

Published GHCR images, Homebrew, `cargo-binstall`, and crates.io publication are
not shipped in this phase. Track those as separate release follow-ups instead of
treating local archives, hosted CLI archives, or local Docker builds as those
distribution channels.

To build the lightweight local Docker image:

```bash
python3 scripts/check_docker_profiles.py
docker build -t mint-sts:local .
scripts/docker_smoke.sh mint-sts:local
docker run --rm mint-sts:local --help
```

The default Docker build is classical RS256 and does not download or build the
OpenSSL/PQC toolchain. It also omits the Redis/Valkey shared-state backend.
Build an HA-capable classical image explicitly when using Redis replay and
revocation:

```bash
docker build --build-arg CARGO_FEATURES=redis-state -t mint-sts:ha-local .
```

Build a PQC-capable image only through the explicit PQC target:

```bash
docker build \
  --target runtime-pqc \
  --build-arg CARGO_FEATURES=pqc \
  -t mint-sts:pqc-local .
```

For a PQC plus Redis/Valkey image, pass both features explicitly:

```bash
docker build \
  --target runtime-pqc \
  --build-arg CARGO_FEATURES=pqc,redis-state \
  -t mint-sts:pqc-ha-local .
```

The Dockerfile is a local build path, not a GHCR publication claim. Runtime
configuration and secrets must be supplied at `docker run` time with env vars and
read-only mounted files; they are not baked into the image:

```bash
docker run --rm -p 8888:8888 \
  --env-file sts.env \
  -v "$PWD/secrets:/run/secrets/sts:ro" \
  mint-sts:local serve
```

The image runs as a non-root `sts` user. Mounted key/JWKS files must be readable
by that user or by a compatible group.

Reference Kubernetes raw manifests and a Terraform Kubernetes module live under
`deploy/`. They mount config and secrets at runtime, keep `replicas=1` until
shared replay is configured, and expect TLS termination at ingress.

## Signing profiles

The default Rust build is classical RS256 only. This keeps the lightweight
library, CLI, and CI path free of the optional OpenSSL/ML-DSA dependency.
Run the classical profile with explicit signing and inbound assertion policy:

```bash
STS_SIGNING_ALG=RS256
STS_PQC_PREFERRED=false
STS_ALLOW_NON_PQC=true
STS_INBOUND_PQC_PREFERRED=false
STS_ALLOW_NON_PQC_INBOUND=true
STS_INBOUND_ASSERTION_ALGS=RS256
STS_SUBJECT_TOKEN_SIGNING_ALGS=RS256
```

PQC preference is STS/resource-server policy, not OAuth-standard client
negotiation. Token requests must not contain a caller-selected minted-token
signing algorithm. To run the PQC profile, build with `--features pqc`, provide
an RFC 9964 AKP private JWK seed file with matching public material, and
configure PQC policy explicitly:

```bash
STS_SIGNING_ALG=ML-DSA-65
STS_PQC_PREFERRED=true
STS_ALLOW_NON_PQC=false
STS_PQC_PREFERRED_ALGS=ML-DSA-65,ML-DSA-87,ML-DSA-44
STS_INBOUND_PQC_PREFERRED=true
STS_ALLOW_NON_PQC_INBOUND=false
STS_INBOUND_ASSERTION_ALGS=ML-DSA-65
```

The published JWKS contains only public `AKP` members (`kty`, `kid`, `use`,
`alg`, `pub`) and never `priv`. ML-DSA support uses OpenSSL 3.5+ through
`openssl-rs`; it is not a FIPS-validation claim.

Target policy can express downstream verification capability:

```json
{
  "api://pqc-vpn": {
    "scopes": ["vpn.connect"],
    "accepted_token_signing_algs": ["ML-DSA-65", "RS256"],
    "pqc_required": true
  }
}
```

When `STS_PQC_PREFERRED=true`, `STS_ALLOW_NON_PQC` defaults to false. If a target
requires PQC, a non-PQC runtime signer fails closed even when non-PQC fallback is
otherwise allowed. If explicit fallback is allowed and RS256 is minted under a
PQC-preferred profile, the token response and metrics include safe evidence such
as `signing_alg_selected`, `pqc_fallback`, and a sanitized fallback reason.

Check compiled PQC/OpenSSL readiness without loading deployment keys:

```bash
cargo run -p mint-sts-cli -- pqc preflight
```

Generate and inspect a local ML-DSA signing key without printing private
material:

```bash
cargo run -p mint-sts-cli -- \
  pqc key generate \
  --alg ML-DSA-65 \
  --out ./secrets/sts_mldsa_private.json \
  --public-jwks-out ./secrets/sts_mldsa_public.jwks.json

cargo run -p mint-sts-cli -- \
  pqc key inspect --file ./secrets/sts_mldsa_private.json
```

Current PQC support is limited to ML-DSA JWS signing, public AKP JWKS
publication, downstream verification, inbound actor/`private_key_jwt` assertion
verification, and a local file-backed ML-DSA generate/inspect/rotate CLI
workflow. External IdP subject-token verification remains governed by the
configured IdP JWKS; do not claim Okta or another IdP issues ML-DSA subject
tokens without live tenant proof. JWE, ML-KEM, encrypt/decrypt endpoints, and
real cloud KMS/HSM providers are not shipped here.

External signing uses an explicit provider selection. The default remains the
file-backed signer:

```bash
STS_SIGNING_PROVIDER=file
OBO_STS_KEY_FILE=/run/secrets/sts/obo_sts_private_key.json
```

`mock-external` is available for CI and local provider-boundary proof. It loads
public key metadata from a public-only JWKS file and signs through the
JOSE-level external-provider trait; it must not be used as a cloud KMS/HSM
claim:

```bash
STS_SIGNING_PROVIDER=mock-external
STS_SIGNING_ALG=RS256
STS_SIGNING_KID=<public-key-id>
STS_SIGNING_PUBLIC_JWKS_FILE=/run/secrets/sts/signing-public-jwks.json
STS_MOCK_EXTERNAL_SIGNER_KEY_FILE=/run/secrets/sts/mock-external-private.json
```

Unsupported providers such as `aws-kms`, `gcp-kms`, and `pkcs11` fail closed
until concrete providers are implemented and tested.

## HTTP Ops

The Rust HTTP runtime serves a curated OpenAPI artifact at `/openapi.json`.
Interactive docs routes such as `/docs` and `/redoc` are not served by default.

Prometheus-style metrics are opt-in with `STS_ENABLE_METRICS=true`; when enabled,
`/metrics` reports exchange outcomes, denial counts by OAuth error code, and the
current replay-cache size. When disabled, `/metrics` is absent.

Replay storage defaults to in-process memory, which is suitable only for local and
single-replica deployments:

```bash
STS_REPLAY_BACKEND=memory
```

For multi-replica deployments, configure a shared file-backed replay directory on a
POSIX shared volume. The replay crate hashes caller-controlled replay keys before
using them as filenames and records with atomic create-new semantics:

```bash
STS_REPLAY_BACKEND=file
STS_REPLAY_DIR=/var/lib/mint-sts/replay
```

If the shared replay directory is unavailable at startup or while serving, replay
enforcement fails closed with service-unavailable semantics. Do not run more than
one STS replica on the default in-memory backend.

## Operator CLI

`mint-sts-cli` also includes offline-safe operator checks:

```bash
cargo run -p mint-sts-cli -- smoke
cargo run -p mint-sts-cli -- smoke --allow-network
cargo run -p mint-sts-cli -- jwks inspect --file public_jwks.json
cargo run -p mint-sts-cli -- key inspect --file public_jwk.json
cargo run -p mint-sts-cli -- key rotate --dry-run \
  --key-file secrets/obo_sts_private_key.json \
  --extra-jwks-file secrets/obo_sts_retiring_jwks.json
cargo run -p mint-sts-cli -- key rotate \
  --key-file secrets/obo_sts_private_key.json \
  --extra-jwks-file secrets/obo_sts_retiring_jwks.json
cargo run -p mint-sts-cli -- dpop key generate \
  --out secrets/dpop_holder_private_jwk.json
cargo run -p mint-sts-cli -- exchange \
  --sts-url http://127.0.0.1:8888/tenant1 \
  --subject-token-file user_access_token.txt \
  --actor-token-file chat-mcp.jwt \
  --audience api://databricks-mcp \
  --scope databricks.read \
  --dpop-key-file secrets/dpop_holder_private_jwk.json \
  --jwks-url http://127.0.0.1:8888/tenant1/jwks
```

`smoke` runs the same startup bootstrap path as the server, but defaults to
offline mode and requires `IDP_JWKS_FILE`; pass `--allow-network` only when live
IdP JWKS retrieval is intentional. Key and JWKS inspection print public metadata
only and refuse private or symmetric JWK input.

`exchange` is a safe RFC 8693 token-exchange client for the Rust STS. It posts
`application/x-www-form-urlencoded` to `/token`, reads subject, actor, and
client assertion values from files, and prints response metadata plus decoded
safe claims by default. Submitted tokens, client assertions, DPoP proofs, raw
JWT IDs, holder-key thumbprints, and the minted access token are not printed
unless `--print-token` is set explicitly. Pass `--jwks-file` or `--jwks-url` to
verify the minted JWT before claims are rendered. `dpop key generate` writes a
private P-256 holder JWK to a new `0600` file without printing private material;
`exchange --dpop-key-file` signs a fresh RFC 9449 token-endpoint proof for the
resolved `POST /token` request and verifies the minted token `cnf.jkt` matches
the holder key. `--dpop-proof-file` remains available to forward a precomputed
DPoP proof in the `DPoP` header for advanced/debug workflows.

The HTTP server also ships online validation endpoints for resource servers and
operators:

- `POST /introspect` implements RFC 7662-style introspection for STS-issued
  access tokens. Callers authenticate with `private_key_jwt`; inactive,
  malformed, expired, revoked, wrong-issuer, or unverifiable tokens return only
  `{"active":false}`.
- `POST /revoke` implements RFC 7009-style revocation for STS-issued access
  tokens. Revocation stores a bounded token fingerprint, not the raw token or
  raw `jti`; unknown or malformed tokens still return HTTP 200.

RFC 9728 protected-resource metadata, MCP challenge routes, and
resource-server validation are QuGateway/gateway responsibilities. `sts-http`
keeps the STS token-exchange and STS-issued token lifecycle surface thin:
`/token`, `/jwks`, RFC 8414 authorization-server metadata, `/introspect`,
`/revoke`, health/readiness, OpenAPI, and optional metrics.
For agentgateway/MCP deployments, use the supported `gateway_exchange` contract
in [docs/operations/agentgateway-sts-integration.md](docs/operations/agentgateway-sts-integration.md).

Offline JWT validation through `/jwks` cannot observe revocation. Resource
servers that need revocation status must call `/introspect` or another online
validation path.

`key rotate` is the file-backed RSA private JWK rotation workflow. `pqc key
rotate` is the matching feature-gated local ML-DSA AKP rotation workflow. Each
command validates the current private JWK and existing public overlap JWKS,
stages the old public key in `OBO_STS_EXTRA_JWKS_FILE`-compatible format, then
atomically replaces the private key using restrictive file permissions on Unix.
The commands print only public key ids, file paths, counts, and restart status;
they do not print private key material. Cloud KMS/HSM rotation remains a
provider-specific future workflow.

## Release shape

Current releases use GitHub tag source archives, tag-driven hosted `mint-sts-cli`
archives when `.github/workflows/release.yml` succeeds, plus locally
reproducible archives from `scripts/package_release.sh`. Workspace crates
inherit `publish = false`; crates.io publication is intentionally out of scope
until the internal crate graph, package names, and public API stability are ready
for an explicit publishing milestone.

Use the readiness gate as the release-candidate source of truth:

```bash
python3 scripts/release_readiness_gate.py --mode local
```

Local mode writes timestamped JSON and Markdown evidence to `dist/readiness/`.
It may skip gates that require external systems, but skipped release-required
gates are explicitly marked as not release-ready.

Release mode fails closed unless the local gates pass and external evidence is
provided for real deployment inputs, real-cluster Kubernetes e2e, and real-tenant
STS acceptance:

```bash
python3 scripts/release_readiness_gate.py --mode release \
  --terraform-plan-evidence ./evidence/terraform-plan.md \
  --kubernetes-e2e-evidence ./evidence/kubernetes-e2e.md \
  --real-tenant-evidence ./evidence/real-tenant-sts.md
```

The gate records the exact git SHA, dirty-worktree state, tool versions,
commands, pass/fail/skipped statuses, logs, and artifact paths. Its local command
set includes:

```bash
cargo fmt --all --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
python3 scripts/security_audit_loop.py
scripts/package_release.sh
shasum -a 256 -c dist/SHA256SUMS
python3 scripts/check_docker_profiles.py
docker build -t mint-sts:local .
docker build --build-arg CARGO_FEATURES=redis-state -t mint-sts:ha-local .
scripts/docker_smoke.sh mint-sts:local
terraform -chdir=deploy/terraform/kubernetes fmt -check
terraform -chdir=deploy/terraform/kubernetes init -backend=false
terraform -chdir=deploy/terraform/kubernetes validate
cargo test -p sts-http --test k8s_manifest_lint
```

GitHub tag source archives, hosted release archives attached by successful
release workflow runs, and local `dist/` archives are the CLI release artifacts
for this phase. `cargo package --workspace` expects internal workspace crates
such as `sts-core` to exist in the crates.io index after Cargo prepares local
`path` dependencies for publication. That is not the current release model and
remains out of scope until a crates.io publishing milestone is opened.

## Live Acceptance Evidence

**MUST CONNECT TO REAL TENANT.**

Release/readiness evidence for identity, MCP, resource-server, or customer-flow
claims must use a real configured tenant such as Okta, a real subject login, real
resource servers, and real STS `/token` calls. Synthetic issuers, generated
tenants, locally fabricated subject tokens, and self-contained "canary" flows are
not acceptable release evidence for this secure token exchange product.

Interactive reauthentication is acceptable and expected for this security
component. If the subject token is absent, expired, near expiry, or scoped to the
wrong audience, the live acceptance run must stop and require a fresh login
rather than substituting a fixture token. Unit and contract tests may use
deterministic fixtures only to prove parser, policy, and negative-path behavior;
they must not be described as customer-flow, live-tenant, or release-readiness
proof.

## License

Mint Secure Token Service (STS) is **source-available** under the [Elastic License 2.0](LICENSE).

You may use, copy, modify, and self-host Mint Secure Token Service (STS) freely. You may **not** provide
Mint Secure Token Service (STS) to third parties as a hosted or managed service. See [`LICENSE`](LICENSE)
for the full terms.

Copyright (c) 2026 Paul Volosen.

## Support and Security

Use GitHub issues for non-sensitive bugs, release-readiness gaps, and feature
work. Use GitHub private vulnerability reporting for suspected vulnerabilities:

https://github.com/paul007ex/mint-sts/security/advisories/new

Release verification and supply-chain evidence are documented in
[Release security](docs/operations/release-security.md). Contribution
requirements are documented in [CONTRIBUTING.md](CONTRIBUTING.md).
