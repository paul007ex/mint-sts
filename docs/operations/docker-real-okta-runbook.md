# Docker Real Okta Runbook

This runbook proves the local Docker runtime image against a real configured
Okta subject token. It uses the same redacted harness as the source-service
proof and keeps Docker smoke separate from real-tenant evidence.

Do not paste raw bearer tokens, subject tokens, actor assertions, client
assertions, DPoP proofs, private keys, Authorization headers, raw JWTs, raw
`jti` values, Redis URLs, or raw replay identifiers into logs, issue comments,
or evidence artifacts.

## Scope

This is a local Docker runtime proof:

| Surface | Status in this runbook |
| --- | --- |
| Local Docker build | Covered. |
| Local container startup | Covered. |
| Real Okta subject-token validation | Covered. |
| RFC 8693 Bearer and DPoP exchanges | Covered. |
| Introspection and revocation | Covered. |
| Negative replay, DPoP, and target checks | Covered. |
| GHCR publication, image signing, hosted attestations | Not covered; tracked separately. |
| Terraform/Kubernetes deployment proof | Not covered; tracked separately. |

## Layout

Use one host secret directory for the container runtime and one host output
directory for generated live-harness inputs. File-backed replay/revocation
state lives in a separate host directory because the secret mount is read-only:

```text
.secrets/
  actor_private_key.json
  sts-container/
    obo_sts_private_key.json
    actor_jwks.json
    target_policy.json
  live-okta-inputs/
    actor-bearer.jwt
    actor-dpop.jwt
    actor-dpop-replay.jwt
    actor-dpop-mismatch.jwt
    actor-invalid-target.jwt
    client-token.jwt
    client-dpop.jwt
    client-dpop-replay.jwt
    client-dpop-mismatch.jwt
    client-invalid-target.jwt
    client-introspect.jwt
    client-revoke.jwt
    client-introspect-after-revoke.jwt
    dpop-proof.jwt
    dpop-wrong-htu.jwt
    live-okta-inputs.env
  okta-subject.jwt
  sts-state/
    replay/
    revoke/
  sts-docker.env
```

The container sees only `.secrets/sts-container` mounted read-only at
`/run/secrets/sts`. The wrapper mounts `.secrets/sts-state` or a temporary
state directory read/write at `/var/lib/mint-sts`.

## Runtime Env File

Create `.secrets/sts-docker.env` for the container. File paths must use the
container mount path:

```bash
IDP_ISSUER=https://trial-5395738.okta.com/oauth2/aus13u46is3QfakEx698
IDP_JWKS_URI=https://trial-5395738.okta.com/oauth2/aus13u46is3QfakEx698/v1/keys
EXPECTED_SUBJECT_AUD=api://obo

STS_SECRETS_DIR=/run/secrets/sts
OBO_STS_KEY_FILE=/run/secrets/sts/obo_sts_private_key.json
ACTOR_JWKS_FILE=/run/secrets/sts/actor_jwks.json
CLIENT_JWKS_FILE=/run/secrets/sts/actor_jwks.json

ACTOR_IDS=chat-mcp,databricks-mcp,servicenow-mcp
CLIENT_IDS=chat-mcp,databricks-mcp,servicenow-mcp
GATEWAY_ACTOR_ID=chat-mcp

STS_SIGNING_PROVIDER=file
STS_SIGNING_KID=sts-delegate-key-1
STS_SIGNING_ALG=RS256
STS_TOKEN_EXCHANGE_MODE=delegation
CLIENT_AUTH_POLICY=auto

STS_PQC_PREFERRED=false
STS_ALLOW_NON_PQC=true
STS_INBOUND_PQC_PREFERRED=false
STS_ALLOW_NON_PQC_INBOUND=true
STS_INBOUND_ASSERTION_ALGS=RS256
STS_SUBJECT_TOKEN_SIGNING_ALGS=RS256

STS_REPLAY_BACKEND=file
STS_REVOCATION_BACKEND=file
LOG_LEVEL=warn
TARGET_POLICY_FILE=/run/secrets/sts/target_policy.json
```

The Docker wrapper overrides these local-only values:

```bash
STS_HTTP_ADDR=0.0.0.0:8888
OBO_STS_ISSUER=http://127.0.0.1:$MINT_STS_DOCKER_PORT
ALLOW_INSECURE_HTTP_BIND=true
STS_REPLAY_DIR=/var/lib/mint-sts/replay
STS_REVOCATION_DIR=/var/lib/mint-sts/revoke
```

`ALLOW_INSECURE_HTTP_BIND=true` is only for local Docker loopback testing. A
production or shared deployment should use an HTTPS issuer and should not rely
on this local-development override.

The wrapper keeps `/run/secrets/sts` read-only and mounts replay/revocation
state separately under `/var/lib/mint-sts`. `/readyz` must fail if the
configured file-backed state directories cannot create, sync, and delete probe
files.

The classical `RS256` and non-PQC flags above are for this Okta lab profile.
They are not a PQC hardening profile.

## Target Policy File

Place `.secrets/sts-container/target_policy.json` on the host:

```json
{
  "api://chat-mcp": {
    "allowed_scopes": ["chat.read"],
    "default_scopes": ["chat.read"],
    "accepted_token_signing_algs": ["RS256"],
    "pqc_required": false,
    "require_dpop": false
  },
  "api://databricks-mcp": {
    "allowed_scopes": ["databricks.read"],
    "default_scopes": ["databricks.read"],
    "accepted_token_signing_algs": ["RS256"],
    "pqc_required": false,
    "require_dpop": false
  },
  "api://servicenow-mcp": {
    "allowed_scopes": ["servicenow.read"],
    "default_scopes": ["servicenow.read"],
    "accepted_token_signing_algs": ["RS256"],
    "pqc_required": false,
    "require_dpop": false
  }
}
```

## Generate Fresh Harness Inputs

After obtaining a real Okta subject access token, generate fresh actor
assertions, client assertions, and DPoP proofs:

```bash
export MINT_STS_DOCKER_PORT=19082
export MINT_STS_DOCKER_BASE_URL="http://127.0.0.1:$MINT_STS_DOCKER_PORT"
export MINT_STS_LIVE_SUBJECT_TOKEN_FILE="$PWD/.secrets/okta-subject.jwt"

python3 scripts/generate_live_okta_inputs.py \
  --out-dir "$PWD/.secrets/live-okta-inputs" \
  --subject-token-file "$MINT_STS_LIVE_SUBJECT_TOKEN_FILE" \
  --actor-private-jwk "$PWD/.secrets/actor_private_key.json" \
  --actor-id "chat-mcp" \
  --client-id "chat-mcp" \
  --sts-issuer "$MINT_STS_DOCKER_BASE_URL" \
  --token-endpoint "$MINT_STS_DOCKER_BASE_URL/token"

. "$PWD/.secrets/live-okta-inputs/live-okta-inputs.env"
```

The actor private key must correspond to the public `kid` entries in
`ACTOR_JWKS_FILE` and `CLIENT_JWKS_FILE`. The generator does not create or
refresh the Okta subject token.

## Run The Docker Evidence Wrapper

```bash
export MINT_STS_DOCKER_ENV_FILE="$PWD/.secrets/sts-docker.env"
export MINT_STS_DOCKER_SECRET_DIR="$PWD/.secrets/sts-container"
export MINT_STS_DOCKER_STATE_DIR="$PWD/.secrets/sts-state"
export MINT_STS_DOCKER_PORT=19082
export MINT_STS_DOCKER_IMAGE="mint-sts:live-e2e"

export MINT_STS_LIVE_AUDIENCE="api://chat-mcp"
export MINT_STS_LIVE_SCOPE="chat.read"
export MINT_STS_LIVE_INVALID_TARGET_AUDIENCE="api://not-allowed"

./scripts/docker_real_okta_e2e.sh
```

The wrapper builds the local `runtime` image, starts the container, waits for
`/livez`, and then runs `scripts/real_okta_curl_e2e.sh` against the published
loopback port. It does not print container logs automatically because runtime
logs can contain deployment-specific values.

## Expected Redacted Evidence

A passing run prints evidence in this shape:

```text
docker_live_e2e=building image=mint-sts:live-e2e target=runtime
docker_live_e2e=starting container=<name> port=19082
docker_live_e2e=container_ready base_url=http://127.0.0.1:19082
real_okta_curl_e2e=starting
livez_status=200
readyz_status=200
metadata_status=200
jwks_status=200
bearer_exchange_status=200
introspection_before_revoke_status=200
introspection_before_revoke_active=true
revocation_status=200
introspection_after_revoke_status=200
introspection_after_revoke_active=false
actor_assertion_replay_status=400
dpop_exchange_status=200
dpop_proof_replay_status=400
dpop_proof_mismatch_status=400
invalid_target_status=400
real_okta_curl_e2e=pass
docker_live_e2e=pass
```

Record only status lines, safe decoded claims, and SHA-256 prefixes. Keep raw
HTTP bodies in the harness temporary directory and delete them after evidence
review unless the release owner asks for a redacted artifact.
