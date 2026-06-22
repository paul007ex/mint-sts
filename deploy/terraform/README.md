# Terraform References

Terraform modules in this directory are reference deployments for Mint STS.

| Module | Status | Purpose |
| --- | --- | --- |
| [`kubernetes/`](kubernetes/) | Reference | Kubernetes deployment module with explicit kubeconfig input, sensitive secret variables, health probes, and Redis/Valkey options for shared state. |

Run module validation from the repository root:

```bash
terraform -chdir=deploy/terraform/kubernetes fmt -check
terraform -chdir=deploy/terraform/kubernetes init -backend=false
terraform -chdir=deploy/terraform/kubernetes validate
python3 scripts/terraform_k8s_static_scan.py
```

Do not place tenant credentials, bearer tokens, assertions, private JWK members,
Redis credentials, or rendered Kubernetes Secrets in Terraform docs or issue
evidence.
