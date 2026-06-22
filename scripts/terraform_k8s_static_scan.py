#!/usr/bin/env python3
"""Static guard for Terraform-authored Kubernetes provider resources."""

from __future__ import annotations

import sys
import re
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
MAIN_TF = REPO / "deploy" / "terraform" / "kubernetes" / "main.tf"
VARIABLES_TF = REPO / "deploy" / "terraform" / "kubernetes" / "variables.tf"
VERSIONS_TF = REPO / "deploy" / "terraform" / "kubernetes" / "versions.tf"
TERRAFORM_PLAN_REDACTED = REPO / "scripts" / "terraform_plan_redacted.py"
QA_EXAMPLE_TFVARS = REPO / "deploy" / "terraform" / "kubernetes" / "examples" / "qa-local.example.tfvars"


def require(text: str, needle: str, label: str, findings: list[str]) -> None:
    if needle not in text:
        findings.append(f"missing {label}: {needle}")


def main() -> int:
    main_tf = MAIN_TF.read_text(encoding="utf-8")
    variables_tf = VARIABLES_TF.read_text(encoding="utf-8")
    versions_tf = VERSIONS_TF.read_text(encoding="utf-8")
    terraform_plan_redacted = TERRAFORM_PLAN_REDACTED.read_text(encoding="utf-8")
    qa_example_tfvars = QA_EXAMPLE_TFVARS.read_text(encoding="utf-8")
    findings: list[str] = []

    require(versions_tf, 'provider "kubernetes"', "explicit Kubernetes provider block", findings)
    require(versions_tf, "config_path", "explicit kubeconfig path binding", findings)

    require(
        main_tf,
        'resource "kubernetes_service_account_v1" "this"',
        "dedicated Kubernetes ServiceAccount",
        findings,
    )
    require(
        main_tf,
        "automount_service_account_token = false",
        "disabled ServiceAccount token automount",
        findings,
    )
    require(main_tf, 'resource "kubernetes_secret_v1" "this"', "Kubernetes Secret resource", findings)
    require(main_tf, '"redis_url"                = var.sts_redis_url', "Secret-backed Redis URL", findings)
    require(variables_tf, "allowed_actors", "target-policy actor binding validation", findings)
    require(variables_tf, "allowed_clients", "target-policy client binding validation", findings)
    require(
        terraform_plan_redacted,
        "obo_sts_private_key_json",
        "Terraform plan redaction for STS private key tfvar",
        findings,
    )
    require(
        terraform_plan_redacted,
        "sts_redis_tls_client_key_pem",
        "Terraform plan redaction for Redis client key tfvar",
        findings,
    )
    require(qa_example_tfvars, "kubernetes_config_path", "QA tfvars kubeconfig input", findings)
    require(qa_example_tfvars, "sts_secret_revision", "QA tfvars secret revision input", findings)
    require(qa_example_tfvars, "obo_sts_private_key_json", "QA tfvars STS private key placeholder", findings)
    require(qa_example_tfvars, "actor_jwks_json", "QA tfvars actor JWKS placeholder", findings)
    require(qa_example_tfvars, "idp_jwks_json", "QA tfvars IdP JWKS placeholder", findings)
    require(qa_example_tfvars, "Do not commit", "QA tfvars secret-handling warning", findings)
    if "STS_REDIS_URL" in main_tf and "secret_key_ref" not in main_tf:
        findings.append("STS_REDIS_URL must be sourced from a Secret key ref")

    config_map_start = main_tf.find('resource "kubernetes_config_map_v1" "this"')
    secret_start = main_tf.find('resource "kubernetes_secret_v1" "this"')
    if config_map_start == -1 or secret_start == -1:
        findings.append("ConfigMap and Secret resource boundaries must be present")
    else:
        config_map_block = main_tf[config_map_start:secret_start]
        credential_url = re.search(r"\bSTS_REDIS_URL\b", config_map_block) or re.search(
            r"\bvar\.sts_redis_url\b", config_map_block
        )
        if credential_url:
            findings.append("Redis URL or credential-bearing values must not be placed in ConfigMap")

    for needle, label in [
        ("run_as_non_root = true", "non-root pod/container security context"),
        ("read_only_root_filesystem  = true", "read-only root filesystem"),
        ("allow_privilege_escalation = false", "no privilege escalation"),
        ('drop = ["ALL"]', "dropped Linux capabilities"),
        ('type = "RuntimeDefault"', "runtime default seccomp"),
        ("read_only  = true", "read-only Secret mount"),
        ('path = "/readyz"', "readiness/startup probe path"),
        ('path = "/livez"', "liveness probe path"),
        ("startup_probe", "startup probe"),
        ("termination_grace_period_seconds = 60", "termination grace"),
        ("pre_stop", "preStop drain hook"),
        ('max_surge       = "0"', "non-overlapping rollout max_surge"),
        ('max_unavailable = "1"', "single-replica rollout max_unavailable"),
        ('topology_key       = "kubernetes.io/hostname"', "hostname topology spread"),
        ('when_unsatisfiable = "DoNotSchedule"', "fail-visible topology spread"),
        ('resource "kubernetes_pod_disruption_budget_v1" "this"', "multi-replica PDB resource"),
        ("count = var.replicas > 1 ? 1 : 0", "PDB limited to multi-replica deployments"),
        ("min_available = 1", "PDB minimum availability"),
        ('force-ssl-redirect" = "true"', "ingress SSL redirect"),
        ("secret_name = var.ingress_tls_secret_name", "ingress TLS secret"),
    ]:
        require(main_tf, needle, label, findings)

    if findings:
        print("terraform_k8s_static_scan=fail")
        for finding in findings:
            print(f"- {finding}")
        return 1

    print("terraform_k8s_static_scan=pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
