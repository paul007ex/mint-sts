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

Historical lab/parity scripts that are not current release tooling belong under
ignored `archive/old-state/`, not in this active directory.
