# Kubernetes Reference Deployment

This reference deployment is for issue #42. It is a starting point for running
`qumint-sts serve`; it is not a production hardening or high-availability claim.

The manifests keep runtime configuration and key material outside the image:

- non-secret runtime values are supplied by `qumint-sts-config`;
- private signing key and trust-anchor JWKS files are mounted from
  `qumint-sts-secrets`;
- the container binds on `0.0.0.0:8888` inside the Pod, so the deployment sets
  `ALLOW_INSECURE_HTTP_BIND=true`; external traffic must terminate TLS before it
  reaches the Service;
- `OBO_STS_ISSUER` is the public HTTPS STS issuer. Do not set it to an
  in-cluster `http://*.svc.cluster.local` Service URL; the runtime rejects
  non-loopback HTTP issuers.
- readiness probes call `/readyz` and liveness probes call `/livez`.
- startup probes call `/readyz` so slow key/JWKS bootstrap is allowed to settle
  before liveness restarts are enforced.
- rollouts use `maxSurge: 0` / `maxUnavailable: 1` so a memory-backed
  single-replica deployment does not temporarily run two independent replay and
  revocation stores during an update.
- termination uses a 60 second grace period plus a short preStop drain delay so
  endpoint removal can propagate before the process exits.
- topology spread is keyed on `kubernetes.io/hostname`; multi-replica reference
  deployments require enough schedulable nodes rather than silently colocating
  all STS Pods on one node.

The raw manifests intentionally set `replicas: 1`. Multi-replica deployments need
shared replay and revocation state before replay and revoke/introspect behavior
are correct across replicas.
The raw manifests use the file-backed STS signing key path; external key custody
requires a provider-boundary implementation such as PR #64 plus a concrete
production provider.

## Configure

Create the namespace and non-secret config:

```bash
kubectl apply -f deploy/kubernetes/namespace.yaml
kubectl apply -f deploy/kubernetes/configmap.yaml
```

Before applying `configmap.yaml`, replace example IDs, issuer, signing key ID,
and policy values with the deployment-owned values for the tenant.

Create the secret from local files. Do not commit the rendered secret:

```bash
kubectl -n qumint-sts create secret generic qumint-sts-secrets \
  --from-file=obo_sts_private_key.json=secrets/obo_sts_private_key.json \
  --from-file=actor_jwks.json=secrets/actor_jwks.json \
  --from-file=client_jwks.json=secrets/client_jwks.json \
  --from-file=idp_jwks.json=secrets/idp_jwks.json
```

If live IdP JWKS retrieval is intended instead of `IDP_JWKS_FILE`, remove the
`IDP_JWKS_FILE` env entry and set `IDP_JWKS_URI` in the ConfigMap.

## Secret Rotation

The STS loads signing key and JWKS material at process startup. Kubernetes may
project changed Secret files into a running Pod, but that does not change the
active in-memory signer or trust anchors. When key or JWKS material changes,
update `qumint-sts-secrets`, change the Pod template annotation
`qumint-sts.io/secret-revision`, and apply the Deployment so Kubernetes rolls
the Pod intentionally.

## Validate

Use the deterministic manifest lint when no Kubernetes cluster is available:

```bash
cargo test -p sts-http --test k8s_manifest_lint
```

Use `kubectl` dry-run only with a configured cluster context. Even
`--dry-run=client` may fetch API discovery or OpenAPI data from the cluster:

```bash
kubectl apply --dry-run=client -f deploy/kubernetes/
```

For full cluster/runtime proof, use a disposable kind or k3d cluster and run:

```bash
scripts/kind_k8s_e2e.sh
```

## Render And Apply

```bash
kubectl apply -f deploy/kubernetes/
kubectl -n qumint-sts rollout status deployment/qumint-sts
```

## Terraform Reference

A Terraform Kubernetes reference module is available in
`deploy/terraform/kubernetes/`. It keeps secret values in sensitive variables and
uses the same single-replica safety scope as the raw manifests.

```bash
terraform -chdir=deploy/terraform/kubernetes fmt -check
terraform -chdir=deploy/terraform/kubernetes init -backend=false
terraform -chdir=deploy/terraform/kubernetes validate
```

## Smoke

```bash
kubectl -n qumint-sts port-forward service/qumint-sts 8888:8888
curl -fsS http://127.0.0.1:8888/.well-known/oauth-authorization-server
curl -fsS http://127.0.0.1:8888/jwks
```

Do not print bearer tokens, assertions, private JWK members, raw JWTs, raw `jti`
values, or Okta tenant secrets in deployment logs or issue evidence.
