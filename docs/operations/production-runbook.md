# Production Runbook

This runbook covers the current Rust STS surface. It assumes `mint-sts-cli
serve` is the runtime entrypoint and that the deployment supplies runtime
configuration, signing key material, IdP/actor/client JWKS, and target policy
through environment variables and mounted files.

## Pre-Deploy Checks

Run these from the exact artifact or image candidate:

```bash
mint-sts-cli --help
mint-sts-cli bootstrap-check
mint-sts-cli smoke
```

Use `mint-sts-cli smoke --allow-network` only when live IdP JWKS retrieval is intentional.

For MCP or agentgateway deployments, also follow
[`agentgateway-sts-integration.md`](agentgateway-sts-integration.md). That
runbook defines the supported `gateway_exchange` path, single-token downstream
contract, and required real-tenant evidence.

**MUST CONNECT TO REAL TENANT** for live deployment evidence. Production
readiness proof must use a real configured issuer, a real authenticated subject
token, real resource-server or MCP endpoints, and real STS `/token` calls.
Synthetic issuers, generated subject tokens, fabricated resource servers, and
self-contained canary flows are not acceptable production evidence. Redact
bearer tokens, assertions, private keys, DPoP proofs, Authorization headers, and
raw replay identifiers.

Interactive reauthentication is acceptable for this security component. If a
subject token is missing, expired, near expiry, or wrong-audience, stop and
reauthenticate the user. Do not use fixture tokens, generated tenants, or local
substitute services to keep a production-readiness run moving.

## Required Startup Invariants

| Check | Why it matters |
| --- | --- |
| `IDP_ISSUER` or `OKTA_ISSUER` is set | Pins the subject-token issuer. |
| `EXPECTED_SUBJECT_AUD` is set | Prevents audience confusion with user tokens minted for another resource. |
| `STS_SUBJECT_TOKEN_SIGNING_ALGS` is set | Pins the JWS algorithms accepted for IdP subject tokens. |
| `OBO_STS_ISSUER` is the public HTTPS issuer, or loopback HTTP for dev | Metadata, token `iss`, and client assertion audiences depend on exact issuer identity. |
| `ACTOR_IDS` or `GATEWAY_ACTOR_ID` is set | Defines which actors may delegate. |
| `ACTOR_JWKS_FILE` and, when separate, `CLIENT_JWKS_FILE` are mounted read-only | Trust anchors must not be writable by the runtime process. |
| `OBO_STS_KEY_FILE` is mounted with private-key file permissions | The STS signing key is high-value key material. |
| Target policy is loaded | Unknown targets deny by default; production backend profiles should bind expected actors/clients with `allowed_actors` and `allowed_clients` when a target belongs to a specific MCP/backend integration. Use `require_dpop=true` for targets that must receive only sender-constrained Mint STS tokens. |
| `STS_ENABLE_METRICS=true` only where metrics scraping is expected | `/metrics` is absent by default. |

## Recommended Alerts

| Signal | Alert when | Likely cause |
| --- | --- | --- |
| Token exchange denial rate | sustained increase in `sts_exchanges_total{result="denied"}` or `sts_denials_total` | client rollout, IdP key drift, bad target policy, attack traffic |
| `invalid_client` denials | sudden spike | actor/client key mismatch, expired assertions, unsupported Authorization header auth |
| `invalid_target` or `invalid_scope` denials | sudden spike | target policy drift or caller requesting wrong audience/scope |
| `invalid_dpop_proof` denials | sudden spike | DPoP clock skew, proof replay, method/path mismatch, or malformed client library |
| Replay cache size | approaching configured replay capacity | replay attack, long leeway, or capacity too small |
| Bootstrap failures | any production deploy failure | bad env, bad key/JWKS material, unavailable IdP discovery/JWKS |
| Signing failures | any nonzero sanitized `server_error` around minting | private key/provider outage or key format mismatch |
| JWKS availability | `/jwks` not reachable or key set does not contain active `kid` | rollout or key publication regression |

## Key Rotation

Current Rust key rotation is file-backed RSA private JWK rotation:

```bash
mint-sts-cli key rotate --dry-run \
  --key-file /run/secrets/sts/obo_sts_private_key.json \
  --extra-jwks-file /run/secrets/sts/obo_sts_retiring_jwks.json

mint-sts-cli key rotate \
  --key-file /run/secrets/sts/obo_sts_private_key.json \
  --extra-jwks-file /run/secrets/sts/obo_sts_retiring_jwks.json
```

Operational sequence:

1. Run `--dry-run` against the mounted files.
2. Rotate the key.
3. Restart or roll the STS so the active signer changes.
4. Keep the retiring public key published for at least `SCOPED_TOKEN_TTL + CLOCK_SKEW_LEEWAY`.
5. Confirm `/jwks` contains the active public key and expected retiring key overlap.
6. Remove the retiring key after the overlap window.

KMS/HSM-backed custody is not shipped yet; track it in the key-custody roadmap.

## Incident Response

| Incident | Immediate action | Follow-up |
| --- | --- | --- |
| Subject token leak | Revoke or disable the upstream user/session at the IdP when supported; reduce TTL exposure through normal expiry. | Preserve redacted logs and affected `sub`/audience metadata only. |
| Scoped token leak | Treat as valid until `exp`; rotate downstream authorization if needed. | Search by safe token fingerprint or decoded non-secret claims, not raw token text. |
| Actor key compromise | Remove the actor key from `ACTOR_JWKS_FILE`, rotate actor credential, restart/reload deployment, and invalidate affected actor assertions by `jti` horizon. | Review actor audit trail and target policy. |
| STS signing key compromise | Rotate STS signing key immediately, remove compromised public key from `/jwks` after emergency decision, and notify resource servers. | Consider rejecting tokens signed by the compromised `kid` at resource servers. |
| Replay/revocation backend exhaustion | Fail closed, scale capacity, investigate replay or revocation volume. | Multi-replica shared state requires shared replay and revocation backends. |
| IdP JWKS outage | Do not disable verification. Use cached or mounted JWKS only if that is already configured and trusted. | Restore discovery/JWKS path and rerun real-tenant live acceptance. |

## Evidence Handling

- Do not paste raw bearer tokens, private JWK members, client assertions, DPoP proofs,
  Authorization headers, or raw `jti` values into tickets or chat.
- Prefer decoded non-secret claims, `kid`, issuer, audience, scope, expiration,
  token length, and SHA-256 fingerprints.
- Keep full sensitive logs in the approved incident evidence store only.

## Rollback Criteria

Rollback a deployment when any of these are true:

- `bootstrap-check` fails.
- `/jwks` does not publish the active signing key.
- Metadata issuer/token/JWKS URLs do not match the public issuer.
- Valid configured exchanges fail after deployment.
- Broad subject tokens are accepted by a downstream resource that should require scoped STS tokens.
- Denial/error metrics show a sustained new failure mode after release.

## Release/Deploy Checklist

Use the release-readiness gate as the release-candidate evidence bundle:

```bash
python3 scripts/release_readiness_gate.py --mode local
python3 scripts/release_readiness_gate.py --mode release \
  --terraform-plan-evidence ./evidence/terraform-plan.md \
  --kubernetes-e2e-evidence ./evidence/kubernetes-e2e.md \
  --real-tenant-evidence ./evidence/real-tenant-sts.md
```

The gate writes timestamped JSON and Markdown reports under `dist/readiness/`.
Release mode fails closed on missing release-required evidence. Local mode may
skip external-system proof, but skipped release-required gates are not
release-ready evidence.

The gate runs or records these underlying checks:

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
python3 scripts/terraform_plan_redacted.py --self-test
cargo test -p sts-http --test k8s_manifest_lint
```

Supply-chain signing, SBOMs, and provenance are part of the release-security
workstream. The readiness report is the release-candidate summary; the command
logs and external evidence files are the supporting detail.

When collecting Terraform plan/apply evidence with secret-bearing variables,
never use a single-line `.tfvars.json` file and never paste raw Terraform failure
output into issue comments or release artifacts. Terraform diagnostics can echo
variable-file source context, including neighboring sensitive values. Use
line-isolated HCL tfvars, keep raw logs in the approved secret-handling store,
and publish only output produced through:

```bash
python3 scripts/terraform_plan_redacted.py -- \
  terraform -chdir=deploy/terraform/kubernetes plan \
  -var-file=/path/to/line-isolated-sensitive.auto.tfvars
```
