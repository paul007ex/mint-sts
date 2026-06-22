# Scripts

This directory contains active engineering and release tooling for Mint STS.

| Script | Purpose |
| --- | --- |
| `security_audit_loop.py` | Main local security gate: formatting, Clippy, architecture checks, RFC matrix checks, Docker profile guard, duplicate dependency review, source scans, and optional strict supply-chain tools. |
| `release_readiness_gate.py` | Builds a timestamped release-readiness evidence bundle and fails release mode when required external evidence is missing. |
| `check_architecture_boundaries.py` | Enforces crate dependency direction, source-size guardrails, and architecture hotspot caps. |
| `check_rfc8693_matrix.py` | Validates the RFC 8693 conformance matrix. |
| `check_docker_profiles.py` | Ensures Docker build profiles keep the lightweight default image separate from explicit alternate builds. |
| `docker_smoke.sh` | Runs a local Docker startup smoke check. |
| `package_release.sh` | Builds the local `mint-sts-cli` release archive. |
| `validate_release_archive.sh` | Verifies release archive layout and executable presence. |
| `generate_release_sbom.py` | Generates SPDX SBOM metadata for release archives. |
| `install_supply_chain_tools.sh` | Installs pinned supply-chain audit tools for strict local/CI gates. |
| `terraform_k8s_static_scan.py` | Static guard for Terraform-authored Kubernetes resources. |
| `terraform_plan_redacted.py` | Runs Terraform plan/validation commands through a redacting output wrapper for secret-bearing tfvars evidence. |
| `kind_k8s_e2e.sh` | Heavy optional kind-based Kubernetes smoke/evidence path. |
| `redis_tls_fixture_test.sh` | Heavy optional Redis/Valkey TLS fixture proof for shared replay/revocation state. |
| `check_python_package.py` | Builds the local Python wheel, runs package metadata checks, installs it into a clean venv, and runs Python client tests without publishing to PyPI/TestPyPI. |
| `real_okta_curl_e2e.sh` | Optional real-tenant curl harness for Bearer token exchange and caller-supplied DPoP proof exchange. Requires real configured subject/actor inputs and prints only redacted evidence. |

Historical lab/parity scripts that are not current release tooling belong under
ignored `archive/old-state/`, not in this active directory.

## Real Okta Curl E2E

`real_okta_curl_e2e.sh` is the checked-in live-tenant evidence harness for issue
#350. It is intentionally input-driven: it does not mint subject tokens, actor
assertions, client assertions, or DPoP proofs. It calls a running Mint STS with
`curl`, stores raw responses only in a `0700` temporary directory, and prints
status codes, decoded claim summaries, and SHA-256 prefixes.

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
JWK in the header. The mismatch proof should intentionally use the wrong `htm`
or `htu` and must be paired with an otherwise fresh actor assertion.

Set `MINT_STS_LIVE_ALLOW_PARTIAL=true` only for local debugging. Release
evidence must run all positive and negative paths.
