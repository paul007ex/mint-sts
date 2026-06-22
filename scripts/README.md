# Scripts

This directory contains active engineering and release tooling for Mint STS.

| Script | Purpose |
| --- | --- |
| `security_audit_loop.py` | Main local security gate: formatting, Clippy, architecture checks, RFC matrix checks, Docker profile guard, duplicate dependency review, source scans, and optional strict supply-chain tools. |
| `release_readiness_gate.py` | Builds a timestamped release-readiness evidence bundle and fails release mode when required external evidence is missing. |
| `check_architecture_boundaries.py` | Enforces crate dependency direction, source-size guardrails, and architecture hotspot caps. |
| `check_docs_examples.py` | Validates active Markdown links, unsafe token-handling patterns, Mermaid blocks when local tooling is available, shell script syntax, and Python example syntax. |
| `check_rfc8693_matrix.py` | Validates the RFC 8693 conformance matrix. |
| `check_docker_profiles.py` | Ensures Docker build profiles keep the lightweight default image separate from explicit alternate builds. |
| `docker_smoke.sh` | Runs a local Docker startup smoke check. |
| `docker_real_okta_e2e.sh` | Builds/runs the local Docker runtime image and executes the real-tenant curl E2E harness against the container. |
| `package_release.sh` | Builds the local `mint-sts-cli` release archive. |
| `validate_release_archive.sh` | Verifies release archive layout and executable presence. |
| `generate_release_sbom.py` | Generates SPDX SBOM metadata for release archives. |
| `install_supply_chain_tools.sh` | Installs pinned supply-chain audit tools for strict local/CI gates. |
| `terraform_k8s_static_scan.py` | Static guard for Terraform-authored Kubernetes resources. |
| `terraform_plan_redacted.py` | Runs Terraform plan/validation commands through a redacting output wrapper for secret-bearing tfvars evidence. |
| `kind_k8s_e2e.sh` | Heavy optional kind-based Kubernetes smoke/evidence path. |
| `redis_tls_fixture_test.sh` | Heavy optional Redis/Valkey TLS fixture proof for shared replay/revocation state. |
| `check_python_package.py` | Builds the local Python wheel, runs package metadata checks, installs it into a clean venv, and runs Python client tests without publishing to PyPI/TestPyPI. |
| `generate_live_okta_inputs.py` | Generates fresh file-backed actor assertions, client assertions, and DPoP proofs for the real Okta live harness without printing raw tokens or assertions. |
| `real_okta_curl_e2e.sh` | Real-tenant curl harness for Bearer-allowed targets and caller-supplied DPoP proof exchange. Requires real configured subject/actor inputs and prints only redacted evidence. |

Historical lab/parity scripts that are not current release tooling belong under
ignored `archive/old-state/`, not in this active directory.

## CLI Archive Packaging

`package_release.sh` builds the host `mint-sts-cli` archive with
`cargo build --locked --release`. The archive contains only the binary,
`README.md`, `INSTALL.md`, and `LICENSE`. The archive name uses the current Rust
host triple. If `TARGET_TRIPLE` is set to a different value, the script fails
instead of producing an archive label that does not match the compiled binary.

The script runs `mint-sts-cli --help` and `mint-sts-cli smoke` before packaging.
`smoke` requires runtime configuration such as `IDP_JWKS_FILE`; without that
configuration the script fails by default. Set
`MINT_STS_PACKAGE_ALLOW_SMOKE_SKIP=true` only for an archive-only local or
hosted build where runtime smoke evidence is tracked separately.

## Real Okta Curl E2E

`real_okta_curl_e2e.sh` is the checked-in live-tenant evidence harness. It is
intentionally input-driven: callers provide subject tokens, actor assertions,
client assertions, and DPoP proofs from the configured tenant/setup. It calls a
running Mint STS with `curl`, stores raw responses only in a `0700` temporary
directory, and prints status codes, decoded claim summaries, and SHA-256
prefixes.

The normal security audit loop runs the harness self-test without tenant
credentials:

```bash
MINT_STS_LIVE_SELF_TEST=true ./scripts/real_okta_curl_e2e.sh
```

That self-test proves the release harness fails closed if a fresh minted token
introspects inactive before revocation or remains active after revocation. It
is local harness validation; real-tenant release evidence uses configured Okta
inputs and live STS `/token` calls.

Generate fresh assertion/proof inputs after obtaining a real subject token:

```bash
python3 scripts/generate_live_okta_inputs.py \
  --out-dir "$PWD/.secrets/live-okta-inputs" \
  --subject-token-file "$PWD/.secrets/okta-subject.jwt" \
  --actor-private-jwk "$PWD/.secrets/actor_private_key.json" \
  --actor-id "chat-mcp" \
  --client-id "chat-mcp" \
  --sts-issuer "http://127.0.0.1:8888" \
  --token-endpoint "http://127.0.0.1:8888/token"

. "$PWD/.secrets/live-okta-inputs/live-okta-inputs.env"
```

The generator writes short-lived assertions and DPoP proofs to `0600` files and
prints only safe metadata and SHA-256 prefixes. It does not generate or refresh
the Okta subject token. The actor/client signing key must match the JWKS files
configured in `ACTOR_JWKS_FILE` and `CLIENT_JWKS_FILE`.

The live harness normalizes file-backed compact JWT/proof inputs into its
private work directory before calling curl. Surrounding whitespace such as a
final newline is stripped; embedded whitespace is rejected. The printed
SHA-256 prefixes are computed from the exact normalized bytes submitted to STS.

Required release-evidence inputs:

```bash
export MINT_STS_LIVE_TOKEN_ENDPOINT="http://127.0.0.1:8080/token"
export MINT_STS_LIVE_AUDIENCE="api://orders"
export MINT_STS_LIVE_SCOPE="orders.read"
export MINT_STS_LIVE_SUBJECT_TOKEN_FILE="$PWD/.secrets/okta-subject.jwt"
export MINT_STS_LIVE_ACTOR_TOKEN_FILE="$PWD/.secrets/actor-bearer.jwt"
export MINT_STS_LIVE_DPOP_ACTOR_TOKEN_FILE="$PWD/.secrets/actor-dpop.jwt"
export MINT_STS_LIVE_DPOP_REPLAY_ACTOR_TOKEN_FILE="$PWD/.secrets/actor-dpop-replay.jwt"
export MINT_STS_LIVE_DPOP_MISMATCH_ACTOR_TOKEN_FILE="$PWD/.secrets/actor-dpop-mismatch.jwt"
export MINT_STS_LIVE_INVALID_TARGET_ACTOR_TOKEN_FILE="$PWD/.secrets/actor-invalid-target.jwt"
export MINT_STS_LIVE_INVALID_TARGET_AUDIENCE="api://not-allowed"
export MINT_STS_LIVE_DPOP_PROOF_FILE="$PWD/.secrets/dpop-proof.jwt"
export MINT_STS_LIVE_DPOP_MISMATCH_PROOF_FILE="$PWD/.secrets/dpop-wrong-htu.jwt"
export MINT_STS_LIVE_INTROSPECT_CLIENT_ASSERTION_FILE="$PWD/.secrets/client-introspect.jwt"
export MINT_STS_LIVE_REVOKE_CLIENT_ASSERTION_FILE="$PWD/.secrets/client-revoke.jwt"
export MINT_STS_LIVE_INTROSPECT_AFTER_REVOKE_CLIENT_ASSERTION_FILE="$PWD/.secrets/client-introspect-after-revoke.jwt"
./scripts/real_okta_curl_e2e.sh
```

If the token endpoint requires private-key JWT client authentication, provide a
fresh client assertion per token-exchange path as needed:
`MINT_STS_LIVE_CLIENT_ASSERTION_FILE`,
`MINT_STS_LIVE_DPOP_CLIENT_ASSERTION_FILE`,
`MINT_STS_LIVE_DPOP_REPLAY_CLIENT_ASSERTION_FILE`,
`MINT_STS_LIVE_DPOP_MISMATCH_CLIENT_ASSERTION_FILE`, and
`MINT_STS_LIVE_INVALID_TARGET_CLIENT_ASSERTION_FILE`.

DPoP proof files must be fresh proofs for the exact token endpoint unless the
path is intentionally testing mismatch. The positive proof must carry
`htm=POST`, `htu=$MINT_STS_LIVE_TOKEN_ENDPOINT`, a fresh `jti`, and a public
JWK in the header. Targets configured with `require_dpop=true` must reject the
same exchange when this header is absent. The mismatch proof should
intentionally use the wrong `htm` or `htu` and must be paired with an otherwise
fresh actor assertion.

Set `MINT_STS_LIVE_ALLOW_PARTIAL=true` only for local debugging. Release
evidence must run all positive and negative paths.

## Docker Real Okta E2E

`docker_real_okta_e2e.sh` is the Docker release-evidence wrapper. It builds the
default `runtime` image, runs `mint-sts-cli serve` as the image
entrypoint, waits for `/livez`, and then delegates to
`real_okta_curl_e2e.sh`. Keys, issuers, JWKS, tenant tokens, and test
credentials stay in runtime mounts or caller-provided input files.

The complete local real-tenant Docker profile is documented in
[`docs/operations/docker-real-okta-runbook.md`](../docs/operations/docker-real-okta-runbook.md).

Required Docker inputs:

```bash
export MINT_STS_DOCKER_ENV_FILE="$PWD/.secrets/sts-docker.env"
export MINT_STS_DOCKER_SECRET_DIR="$PWD/.secrets/sts-container"
export MINT_STS_DOCKER_STATE_DIR="$PWD/.secrets/sts-state"
export MINT_STS_DOCKER_PORT=19082
./scripts/docker_real_okta_e2e.sh
```

The env file should contain the same runtime configuration used by
`mint-sts-cli serve`, with file paths pointing at the mounted container path
`/run/secrets/sts/...`. The wrapper owns the container-only bind and state paths
and overrides:

```bash
STS_HTTP_ADDR=0.0.0.0:8888
OBO_STS_ISSUER=http://127.0.0.1:$MINT_STS_DOCKER_PORT
ALLOW_INSECURE_HTTP_BIND=true
STS_SECRETS_DIR=/run/secrets/sts
STS_REPLAY_DIR=/var/lib/mint-sts/replay
STS_REVOCATION_DIR=/var/lib/mint-sts/revoke
```

`ALLOW_INSECURE_HTTP_BIND=true` is used here only because the container must
listen on a non-loopback interface while the host publishes it back to
`127.0.0.1`. Production deployments should use an HTTPS issuer instead.

Secrets are mounted read-only at `/run/secrets/sts`. Replay and revocation
state are mounted separately at `/var/lib/mint-sts` so file-backed state can be
writable without making secrets writable. If `MINT_STS_DOCKER_STATE_DIR` is not
set, the wrapper creates a temporary local state directory and removes it at
exit.

All `MINT_STS_LIVE_*` variables documented above still come from the host
environment and must point to real live-tenant token/proof/assertion files. The
wrapper does not print container logs automatically because runtime logs may
contain deployment-specific values.
