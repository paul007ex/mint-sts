# Terraform Kubernetes Reference Deployment

This module is a reference deployment for `mint-sts-cli serve`. It is intentionally
small and keeps runtime configuration, trust anchors, and signing material outside
the image.

Current safety scope:

- `replicas` defaults to `1`. Values greater than `1` require both
  `sts_replay_backend=redis` and `sts_revocation_backend=redis`; memory-backed
  replay or revocation remains single-replica only.
- Redis/Valkey replay and revocation require an image built with the
  `redis-state` Cargo feature. The default Docker build is lightweight and
  intentionally omits Redis.
- signing uses the file-backed STS private JWK path unless an external signer PR is
  merged and configured separately.
- ingress TLS is expected at the cluster edge; the Pod binds HTTP only inside the
  cluster.
- `sts_issuer` must be the public HTTPS STS issuer. Do not set it to an
  in-cluster `http://*.svc.cluster.local` Service URL; the runtime rejects
  non-loopback HTTP issuers.
- rollouts use `max_surge=0` and `max_unavailable=1` to avoid overlapping
  memory-backed STS Pods during a single-replica update.
- termination uses a 60 second grace period plus a short preStop drain delay.
- topology spread is keyed on `kubernetes.io/hostname`; multi-replica plans need
  enough schedulable nodes rather than silently colocating all replicas.
- the Pod uses a dedicated ServiceAccount with token automount disabled because
  the STS does not call the Kubernetes API.
- a PodDisruptionBudget is rendered only for `replicas > 1`; the single-replica
  reference deployment intentionally does not imply HA.
- startup probes call `/readyz` so slow key/JWKS bootstrap is allowed to settle
  before liveness restarts are enforced.
- secret values are sensitive Terraform variables and must not be committed.

## Validate

```bash
terraform -chdir=deploy/terraform/kubernetes fmt -check
terraform -chdir=deploy/terraform/kubernetes init -backend=false
terraform -chdir=deploy/terraform/kubernetes validate
python3 scripts/terraform_k8s_static_scan.py
python3 scripts/terraform_plan_redacted.py --self-test
```

`kubernetes_config_path` is required for `plan` and `apply`. This reference
module intentionally does not rely on the Kubernetes provider's ambient default,
which can otherwise fall back to `http://localhost/api/v1` and fail late during
apply. Pass an explicit kubeconfig path and, when needed, an explicit context:

```bash
-var="kubernetes_config_path=$HOME/.kube/config" \
-var="kubernetes_config_context=your-context"
```

## Example Plan

For reproducible QA/local-k3d evidence, start from the checked-in example
profile and copy it to an ignored local path:

```bash
mkdir -p .local/terraform
cp deploy/terraform/kubernetes/examples/qa-local.example.tfvars \
  .local/terraform/qa-local.auto.tfvars
chmod 600 .local/terraform/qa-local.auto.tfvars
```

Edit `.local/terraform/qa-local.auto.tfvars` before running Terraform:

- set `kubernetes_config_path` and, if needed, `kubernetes_config_context`
- set the real `idp_issuer`, `expected_subject_aud`, and public HTTPS
  `sts_issuer`
- set the actor/client ids used by the deployment under test
- replace the placeholder STS private JWK and JWKS JSON blocks from local secret
  files or a secret manager
- increment `sts_secret_revision` whenever mounted key or JWKS material changes

Do not commit `.local/terraform/qa-local.auto.tfvars`. Do not put private keys,
bearer tokens, subject tokens, assertions, Redis URLs, passwords, or tenant
secrets in a tracked tfvars file.

Do not use a single-line `.tfvars.json` file for secret-bearing plan evidence.
Terraform diagnostics can echo the source line for an unrelated validation
failure, including neighboring sensitive fields before Terraform sensitivity
redaction helps. Prefer HCL tfvars with one variable per line, heredocs for JSON,
or secret-manager injection. For issue comments, CI logs, and release evidence,
run plan commands through the redacting wrapper and review the raw output only in
an approved secret-handling location:

```bash
python3 scripts/terraform_plan_redacted.py -- \
  terraform -chdir=deploy/terraform/kubernetes plan \
  -var-file=/path/to/line-isolated-sensitive.auto.tfvars
```

Recommended QA command sequence:

```bash
terraform -chdir=deploy/terraform/kubernetes fmt -check
terraform -chdir=deploy/terraform/kubernetes init -backend=false
terraform -chdir=deploy/terraform/kubernetes validate
python3 scripts/terraform_k8s_static_scan.py

python3 scripts/terraform_plan_redacted.py -- \
  terraform -chdir=deploy/terraform/kubernetes plan \
  -input=false \
  -var-file="$PWD/.local/terraform/qa-local.auto.tfvars" \
  -out=/tmp/mint-sts-qa.plan

terraform -chdir=deploy/terraform/kubernetes apply \
  -input=false \
  /tmp/mint-sts-qa.plan

kubectl --kubeconfig "$KUBECONFIG" -n mint-sts rollout status deploy/mint-sts
kubectl --kubeconfig "$KUBECONFIG" -n mint-sts get pods,svc
```

Local endpoint smoke after apply:

```bash
kubectl --kubeconfig "$KUBECONFIG" -n mint-sts port-forward svc/mint-sts 8888:8888
curl -fsS http://127.0.0.1:8888/livez
curl -fsS http://127.0.0.1:8888/readyz
curl -fsS http://127.0.0.1:8888/.well-known/oauth-authorization-server
curl -fsS http://127.0.0.1:8888/jwks
```

Runtime STS proof should use the same real-tenant harness as local and Docker
evidence, with fresh input files generated for the forwarded token endpoint:

```bash
export MINT_STS_LIVE_STS_BASE_URL="http://127.0.0.1:8888"
export MINT_STS_LIVE_TOKEN_ENDPOINT="$MINT_STS_LIVE_STS_BASE_URL/token"
export MINT_STS_LIVE_AUDIENCE="api://chat-mcp"
export MINT_STS_LIVE_SCOPE="chat.read"
export MINT_STS_LIVE_INVALID_TARGET_AUDIENCE="api://not-allowed"

python3 scripts/generate_live_okta_inputs.py \
  --out-dir "$PWD/.secrets/live-okta-inputs" \
  --subject-token-file "$PWD/.secrets/okta-subject.jwt" \
  --actor-private-jwk "$PWD/.secrets/actor_private_key.json" \
  --actor-id "chat-mcp" \
  --client-id "chat-mcp" \
  --sts-issuer "$MINT_STS_LIVE_STS_BASE_URL" \
  --token-endpoint "$MINT_STS_LIVE_TOKEN_ENDPOINT"

. "$PWD/.secrets/live-okta-inputs/live-okta-inputs.env"
./scripts/real_okta_curl_e2e.sh
```

Cleanup:

```bash
terraform -chdir=deploy/terraform/kubernetes destroy \
  -input=false \
  -var-file="$PWD/.local/terraform/qa-local.auto.tfvars"
rm -f /tmp/mint-sts-qa.plan
```

Keep static Terraform validation evidence separate from real cluster evidence:
static validation proves the module shape; plan/apply/readiness/live-harness
evidence proves the target QA cluster and tenant.

```bash
terraform -chdir=deploy/terraform/kubernetes plan \
  -var="kubernetes_config_path=$HOME/.kube/config" \
  -var='idp_issuer=https://your-idp.example.invalid/oauth2/default' \
  -var='expected_subject_aud=api://chat-mcp' \
  -var='sts_issuer=https://sts.example.invalid' \
  -var='actor_ids=chat-mcp' \
  -var='client_ids=chat-mcp' \
  -var='gateway_actor_id=chat-mcp' \
  -var='sts_signing_provider=file' \
  -var='sts_signing_kid=sts-key-2026-06' \
  -var='sts_secret_revision=sts-secrets-2026-06-20' \
  -var='sts_pqc_preferred=false' \
  -var='sts_allow_non_pqc=true' \
  -var='sts_inbound_pqc_preferred=false' \
  -var='sts_allow_non_pqc_inbound=true' \
  -var='sts_signing_alg=RS256' \
  -var='sts_inbound_assertion_algs=RS256' \
  -var='sts_subject_token_signing_algs=RS256' \
  -var='token_exchange_mode=delegation' \
  -var='client_auth_policy=auto' \
  -var='sts_replay_backend=memory' \
  -var='sts_revocation_backend=memory' \
  -var='log_level=info' \
  -var='log_format=json' \
  -var='target_policy_json={"api://chat-mcp":{"allowed_scopes":["chat.read"],"default_scopes":["chat.read"],"allowed_actors":["chat-mcp"],"allowed_clients":["chat-mcp"],"require_dpop":false}}' \
  -var='obo_sts_private_key_json=<redacted>' \
  -var='actor_jwks_json=<redacted>' \
  -var='client_jwks_json=<redacted>' \
  -var='idp_jwks_json=<redacted>'
```

Do not paste real bearer tokens, assertions, private JWK members, Authorization
headers, raw JWTs, raw `jti` values, or tenant secrets into issue evidence.
Do not attach raw Terraform failure output when secret tfvars are involved; attach
only redacted output from `scripts/terraform_plan_redacted.py`.

For multi-replica production validation, set both shared-state backends to
`redis` and pass a TLS Redis/Valkey URL through sensitive tfvars or a secret
manager. If the endpoint uses a private CA or requires client-certificate
authentication, pass the PEM material through sensitive variables; the module
mounts the PEMs from the Kubernetes Secret and exposes only file paths to the
runtime:

```bash
python3 scripts/check_docker_profiles.py
docker build --build-arg CARGO_FEATURES=redis-state -t mint-sts:ha-local .

terraform -chdir=deploy/terraform/kubernetes plan \
  -var='image=mint-sts:ha-local' \
  -var='replicas=2' \
  -var='sts_replay_backend=redis' \
  -var='sts_revocation_backend=redis' \
  -var='sts_redis_url=rediss://<redacted>@redis.example.invalid:6380/0' \
  -var='sts_redis_url_scheme=rediss' \
  -var='sts_redis_tls_ca_pem=<redacted-ca-pem>' \
  -var='sts_redis_tls_client_cert_pem=<redacted-client-cert-pem>' \
  -var='sts_redis_tls_client_key_pem=<redacted-client-key-pem>' \
  -var='sts_redis_key_prefix=mint-prod' \
  -var='sts_redis_timeout_ms=500' \
  ...
```

Do not put Redis credentials in a ConfigMap. The module writes `sts_redis_url`
to the Kubernetes Secret and exposes it to the Pod as `STS_REDIS_URL`. Optional
Redis TLS CA/client PEMs are also Secret entries; the ConfigMap contains only
`STS_REDIS_TLS_CA_FILE`, `STS_REDIS_TLS_CLIENT_CERT_FILE`, and
`STS_REDIS_TLS_CLIENT_KEY_FILE` paths when those PEMs are provided. Client cert
and key must be provided together.

For local plaintext Redis/Valkey validation only, set
`-var='sts_redis_allow_plaintext=true'`, `-var='sts_redis_url_scheme=redis'`,
and use a `redis://` URL. Keep the default `false` for production deployments.
Terraform validates the non-sensitive scheme declaration instead of parsing the
credential-bearing URL in a validation error path. The STS runtime still parses
`STS_REDIS_URL`, rejects unsupported schemes at startup, and enforces
`rediss://` when `STS_REDIS_REQUIRE_TLS=true`.

A Redis-configured deployment using a lightweight image fails startup clearly
instead of falling back to memory.

For local TLS proof without a managed Redis endpoint, run:

```bash
scripts/redis_tls_fixture_test.sh
```

The fixture generates a one-day private CA, starts TLS-only Redis with password
and client-certificate auth, and runs the ignored live replay/revocation test
against a redacted `rediss://` endpoint without disabling certificate
validation.

## Secret Rotation

The STS loads signing key and JWKS material at process startup. Kubernetes may
project changed Secret files into a running Pod, but that does not change the
active in-memory signer or trust anchors. When mounted key or JWKS material
changes, update the Secret and change `sts_secret_revision` in the same Terraform
apply. The module writes that revision to the Pod template annotation
`mint-sts.io/secret-revision`, which forces a rollout without publishing a
hash of private key material.
