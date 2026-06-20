# Terraform Kubernetes Reference Deployment

This module is a reference deployment for `qumint-sts serve`. It is intentionally
small and keeps runtime configuration, trust anchors, and signing material outside
the image.

Current safety scope:

- `replicas` defaults to `1`. Values greater than `1` require both
  `sts_replay_backend=redis` and `sts_revocation_backend=redis`; memory-backed
  replay or revocation remains single-replica only.
- signing uses the file-backed STS private JWK path unless an external signer PR is
  merged and configured separately.
- ingress TLS is expected at the cluster edge; the Pod binds HTTP only inside the
  cluster.
- `sts_issuer` must be the public HTTPS STS issuer. Do not set it to an
  in-cluster `http://*.svc.cluster.local` Service URL; the runtime rejects
  non-loopback HTTP issuers.
- secret values are sensitive Terraform variables and must not be committed.

## Validate

```bash
terraform -chdir=deploy/terraform/kubernetes fmt -check
terraform -chdir=deploy/terraform/kubernetes init -backend=false
terraform -chdir=deploy/terraform/kubernetes validate
```

## Example Plan

```bash
terraform -chdir=deploy/terraform/kubernetes plan \
  -var='idp_issuer=https://your-idp.example.invalid/oauth2/default' \
  -var='expected_subject_aud=api://chat-mcp' \
  -var='sts_issuer=https://sts.example.invalid' \
  -var='actor_ids=chat-mcp' \
  -var='client_ids=chat-mcp' \
  -var='gateway_actor_id=chat-mcp' \
  -var='sts_signing_provider=file' \
  -var='sts_signing_kid=sts-key-2026-06' \
  -var='sts_secret_revision=sts-secrets-2026-06-20' \
  -var='sts_signing_alg=RS256' \
  -var='sts_pqc_preferred=false' \
  -var='sts_allow_non_pqc=true' \
  -var='sts_inbound_pqc_preferred=false' \
  -var='sts_allow_non_pqc_inbound=true' \
  -var='sts_inbound_assertion_algs=RS256' \
  -var='sts_subject_token_signing_algs=RS256' \
  -var='token_exchange_mode=delegation' \
  -var='client_auth_policy=auto' \
  -var='sts_replay_backend=memory' \
  -var='sts_revocation_backend=memory' \
  -var='log_level=info' \
  -var='log_format=json' \
  -var='target_policy_json={"api://chat-mcp":{"allowed_scopes":["chat.read"],"default_scopes":["chat.read"]}}' \
  -var='obo_sts_private_key_json=<redacted>' \
  -var='actor_jwks_json=<redacted>' \
  -var='client_jwks_json=<redacted>' \
  -var='idp_jwks_json=<redacted>'
```

Do not paste real bearer tokens, assertions, private JWK members, Authorization
headers, raw JWTs, raw `jti` values, or tenant secrets into issue evidence.

For multi-replica validation, set both shared-state backends to `redis` and pass
the Redis/Valkey URL through sensitive tfvars or a secret manager:

```bash
terraform -chdir=deploy/terraform/kubernetes plan \
  -var='replicas=2' \
  -var='sts_replay_backend=redis' \
  -var='sts_revocation_backend=redis' \
  -var='sts_redis_url=redis://<redacted>@redis.example.invalid:6379/0' \
  -var='sts_redis_key_prefix=qumint-prod' \
  -var='sts_redis_timeout_ms=500' \
  ...
```

Do not put Redis credentials in a ConfigMap. The module writes `sts_redis_url`
to the Kubernetes Secret and exposes it to the Pod as `STS_REDIS_URL`.

## Secret Rotation

The STS loads signing key and JWKS material at process startup. Kubernetes may
project changed Secret files into a running Pod, but that does not change the
active in-memory signer or trust anchors. When mounted key or JWKS material
changes, update the Secret and change `sts_secret_revision` in the same Terraform
apply. The module writes that revision to the Pod template annotation
`qumint-sts.io/secret-revision`, which forces a rollout without publishing a
hash of private key material.
