#!/usr/bin/env python3
"""Create a timestamped Mint Secure Token Service (STS) release-readiness evidence bundle."""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


REPO = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT_DIR = REPO / "dist" / "readiness"


@dataclasses.dataclass
class Gate:
    gate_id: str
    description: str
    status: str
    required_for_release: bool
    command: list[str] | None = None
    duration_seconds: float | None = None
    exit_code: int | None = None
    artifact_paths: list[str] = dataclasses.field(default_factory=list)
    note: str = ""

    def as_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def timestamp() -> str:
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def stamp_for_filename(value: str) -> str:
    return value.replace(":", "").replace("-", "").replace("Z", "Z")


def run_text(command: list[str]) -> tuple[int, str]:
    try:
        completed = subprocess.run(
            command,
            cwd=REPO,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
    except OSError as exc:
        return 127, str(exc)
    return completed.returncode, completed.stdout.strip()


def tool_versions() -> dict[str, dict[str, str | int]]:
    commands = {
        "git": ["git", "--version"],
        "rustc": ["rustc", "--version"],
        "cargo": ["cargo", "--version"],
        "python3": ["python3", "--version"],
        "docker": ["docker", "--version"],
        "terraform": ["terraform", "version", "-json"],
        "kubectl": ["kubectl", "version", "--client=true", "--output=json"],
    }
    versions: dict[str, dict[str, str | int]] = {}
    for name, command in commands.items():
        if shutil.which(command[0]) is None:
            versions[name] = {"status": "missing"}
            continue
        code, output = run_text(command)
        versions[name] = {"status": "present", "exit_code": code, "output": output[:4000]}
    return versions


def git_metadata() -> dict[str, str | bool]:
    sha_code, sha = run_text(["git", "rev-parse", "HEAD"])
    branch_code, branch = run_text(["git", "branch", "--show-current"])
    status_code, status = run_text(["git", "status", "--porcelain"])
    remote_code, remote = run_text(["git", "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"])
    return {
        "sha": sha if sha_code == 0 else "unknown",
        "branch": branch if branch_code == 0 else "unknown",
        "upstream": remote if remote_code == 0 else "unknown",
        "dirty": bool(status.strip()) if status_code == 0 else True,
        "status": status,
    }


def command_log_path(output_dir: Path, stamp: str, gate_id: str) -> Path:
    return output_dir / f"{stamp}-{gate_id}.log"


def run_gate(
    *,
    gate_id: str,
    description: str,
    command: list[str],
    output_dir: Path,
    stamp: str,
    required_for_release: bool,
    optional_tool: bool = False,
    skip: bool = False,
    skip_note: str = "",
) -> Gate:
    log_path = command_log_path(output_dir, stamp, gate_id)
    if skip:
        log_path.write_text(f"skipped: {skip_note}\ncommand: {' '.join(command)}\n", encoding="utf-8")
        return Gate(
            gate_id=gate_id,
            description=description,
            status="skipped",
            required_for_release=required_for_release,
            command=command,
            artifact_paths=[str(log_path.relative_to(REPO))],
            note=skip_note,
        )

    if shutil.which(command[0]) is None:
        status = "skipped" if optional_tool else "fail"
        note = f"required tool missing: {command[0]}"
        log_path.write_text(f"{note}\ncommand: {' '.join(command)}\n", encoding="utf-8")
        return Gate(
            gate_id=gate_id,
            description=description,
            status=status,
            required_for_release=required_for_release,
            command=command,
            artifact_paths=[str(log_path.relative_to(REPO))],
            note=note,
        )

    started = time.monotonic()
    completed = subprocess.run(
        command,
        cwd=REPO,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    duration = time.monotonic() - started
    log_path.write_text(completed.stdout, encoding="utf-8")
    return Gate(
        gate_id=gate_id,
        description=description,
        status="pass" if completed.returncode == 0 else "fail",
        required_for_release=required_for_release,
        command=command,
        duration_seconds=round(duration, 3),
        exit_code=completed.returncode,
        artifact_paths=[str(log_path.relative_to(REPO))],
    )


def evidence_path(args: argparse.Namespace, attr: str, env_name: str) -> str:
    value = getattr(args, attr)
    if value:
        return value
    return os.environ.get(env_name, "")


def evidence_gate(gate_id: str, description: str, path_value: str, required_for_release: bool) -> Gate:
    if not path_value:
        return Gate(
            gate_id=gate_id,
            description=description,
            status="skipped",
            required_for_release=required_for_release,
            note="no evidence path supplied",
        )

    path = Path(path_value).expanduser()
    if not path.exists() or not path.is_file() or path.stat().st_size == 0:
        return Gate(
            gate_id=gate_id,
            description=description,
            status="fail",
            required_for_release=required_for_release,
            artifact_paths=[str(path)],
            note="evidence path is missing, not a file, or empty",
        )

    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return Gate(
        gate_id=gate_id,
        description=description,
        status="pass",
        required_for_release=required_for_release,
        artifact_paths=[str(path)],
        note=f"sha256={digest} size={path.stat().st_size}",
    )


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Mint Secure Token Service (STS) Release Readiness Report",
        "",
        f"- Timestamp: `{report['timestamp']}`",
        f"- Mode: `{report['mode']}`",
        f"- Git SHA: `{report['git']['sha']}`",
        f"- Branch: `{report['git']['branch']}`",
        f"- Upstream: `{report['git']['upstream']}`",
        f"- Dirty worktree: `{str(report['git']['dirty']).lower()}`",
        f"- Release ready: `{str(report['release_ready']).lower()}`",
        "",
        "## Gates",
        "",
        "| Gate | Status | Release Required | Evidence | Note |",
        "| --- | --- | --- | --- | --- |",
    ]
    for gate in report["gates"]:
        artifacts = "<br>".join(f"`{path}`" for path in gate["artifact_paths"]) or ""
        note = gate["note"].replace("|", "\\|")
        lines.append(
            f"| `{gate['gate_id']}` | `{gate['status']}` | "
            f"`{str(gate['required_for_release']).lower()}` | {artifacts} | {note} |"
        )

    lines.extend(
        [
            "",
            "## Tool Versions",
            "",
            "```json",
            json.dumps(report["tool_versions"], indent=2, sort_keys=True),
            "```",
        ]
    )
    return "\n".join(lines) + "\n"


def build_report(args: argparse.Namespace) -> tuple[dict[str, Any], Path, Path]:
    output_dir = Path(args.output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    started_at = timestamp()
    stamp = stamp_for_filename(started_at)

    gates: list[Gate] = []
    skip_heavy_note = "--skip-heavy requested for script validation; not release evidence"

    git = git_metadata()
    gates.append(
        Gate(
            gate_id="git-clean",
            description="Working tree is clean for a reproducible release candidate.",
            status="pass" if not git["dirty"] else "skipped",
            required_for_release=True,
            note=(
                "release candidates must be built from committed source"
                if git["dirty"]
                else "working tree is clean"
            ),
        )
    )

    command_gates = [
        (
            "cargo-fmt",
            "Rust formatting gate.",
            ["cargo", "fmt", "--all", "--check"],
            True,
            False,
            False,
        ),
        (
            "cargo-test-workspace",
            "Workspace test gate.",
            ["cargo", "test", "--workspace"],
            True,
            True,
            False,
        ),
        (
            "cargo-clippy-workspace",
            "Workspace Clippy warning-deny gate.",
            ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"],
            True,
            True,
            False,
        ),
        (
            "secure-rust-audit-loop",
            "Secure Rust audit loop.",
            ["python3", "scripts/security_audit_loop.py"],
            True,
            True,
            False,
        ),
        (
            "release-archive-package",
            "Local CLI release archive, checksum, SBOM, and layout validation.",
            ["scripts/package_release.sh"],
            True,
            True,
            False,
        ),
        (
            "release-archive-checksum",
            "Release archive checksum verification.",
            ["shasum", "-a", "256", "-c", "dist/SHA256SUMS"],
            True,
            True,
            False,
        ),
        (
            "docker-profile-contract",
            "Validate Docker default/classical and explicit PQC build profile boundaries.",
            ["python3", "scripts/check_docker_profiles.py"],
            True,
            True,
            False,
        ),
        (
            "docker-build-lightweight",
            "Build lightweight local Docker image.",
            ["docker", "build", "-t", "mint-sts:local", "."],
            True,
            True,
            True,
        ),
        (
            "docker-build-ha",
            "Build HA-capable local Docker image with Redis/Valkey state.",
            ["docker", "build", "--build-arg", "CARGO_FEATURES=redis-state", "-t", "mint-sts:ha-local", "."],
            True,
            True,
            True,
        ),
        (
            "docker-smoke",
            "Smoke the lightweight Docker image.",
            ["scripts/docker_smoke.sh", "mint-sts:local"],
            True,
            True,
            True,
        ),
        (
            "terraform-fmt",
            "Terraform reference module formatting.",
            ["terraform", "-chdir=deploy/terraform/kubernetes", "fmt", "-check"],
            True,
            False,
            True,
        ),
        (
            "terraform-init",
            "Terraform reference module init without backend.",
            ["terraform", "-chdir=deploy/terraform/kubernetes", "init", "-backend=false"],
            True,
            False,
            True,
        ),
        (
            "terraform-validate",
            "Terraform reference module validation.",
            ["terraform", "-chdir=deploy/terraform/kubernetes", "validate"],
            True,
            False,
            True,
        ),
        (
            "terraform-k8s-static-scan",
            "Static guard for Terraform-authored Kubernetes provider resources.",
            ["python3", "scripts/terraform_k8s_static_scan.py"],
            True,
            False,
            False,
        ),
        (
            "terraform-plan-redaction",
            "Redaction guard for Terraform diagnostics from secret-bearing tfvars.",
            ["python3", "scripts/terraform_plan_redacted.py", "--self-test"],
            True,
            False,
            False,
        ),
        (
            "kubernetes-manifest-lint",
            "Deterministic raw Kubernetes manifest lint.",
            ["cargo", "test", "-p", "sts-http", "--test", "k8s_manifest_lint"],
            True,
            False,
            False,
        ),
    ]

    for gate_id, description, command, required_for_release, heavy, optional_tool in command_gates:
        gates.append(
            run_gate(
                gate_id=gate_id,
                description=description,
                command=command,
                output_dir=output_dir,
                stamp=stamp,
                required_for_release=required_for_release,
                optional_tool=optional_tool and args.mode == "local",
                skip=args.skip_heavy and heavy,
                skip_note=skip_heavy_note,
            )
        )

    gates.extend(
        [
            evidence_gate(
                "terraform-plan-evidence",
                "Redacted Terraform plan/apply evidence using real deployment inputs.",
                evidence_path(args, "terraform_plan_evidence", "MINT_STS_TERRAFORM_PLAN_EVIDENCE"),
                True,
            ),
            evidence_gate(
                "kubernetes-e2e-evidence",
                "Real-cluster Kubernetes e2e evidence, including readiness and token lifecycle proof.",
                evidence_path(args, "kubernetes_e2e_evidence", "MINT_STS_KUBERNETES_E2E_EVIDENCE"),
                True,
            ),
            evidence_gate(
                "real-tenant-evidence",
                "Real tenant STS acceptance evidence with real issuer, subject token, and STS /token call.",
                evidence_path(args, "real_tenant_evidence", "MINT_STS_REAL_TENANT_EVIDENCE"),
                True,
            ),
        ]
    )

    if args.mode == "release":
        for gate in gates:
            if gate.required_for_release and gate.status == "skipped":
                gate.status = "fail"
                gate.note = f"{gate.note}; release mode fails closed on missing release evidence".strip("; ")

    release_ready = args.mode == "release" and all(gate.status == "pass" for gate in gates)
    report: dict[str, Any] = {
        "schema_version": 1,
        "timestamp": started_at,
        "mode": args.mode,
        "release_ready": release_ready,
        "git": git,
        "tool_versions": tool_versions(),
        "gates": [gate.as_dict() for gate in gates],
    }

    json_path = output_dir / f"{stamp}-mint-sts-readiness.json"
    md_path = output_dir / f"{stamp}-mint-sts-readiness.md"
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return report, json_path, md_path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("local", "release"), default="local")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument(
        "--skip-heavy",
        action="store_true",
        help="skip heavyweight local gates; invalid for release evidence",
    )
    parser.add_argument("--terraform-plan-evidence", help="path to Terraform plan/apply evidence")
    parser.add_argument("--kubernetes-e2e-evidence", help="path to real-cluster Kubernetes e2e evidence")
    parser.add_argument("--real-tenant-evidence", help="path to real tenant STS acceptance evidence")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.mode == "release" and args.skip_heavy:
        print("--skip-heavy is not valid in release mode", file=sys.stderr)
        return 2

    report, json_path, md_path = build_report(args)
    failed = [gate for gate in report["gates"] if gate["status"] == "fail"]
    skipped_required = [
        gate for gate in report["gates"] if gate["required_for_release"] and gate["status"] == "skipped"
    ]
    print(f"readiness_report_json={json_path}")
    print(f"readiness_report_markdown={md_path}")
    print(f"release_ready={str(report['release_ready']).lower()}")

    if failed:
        print("failed_gates=" + ",".join(gate["gate_id"] for gate in failed), file=sys.stderr)
        return 1
    if args.mode == "local" and skipped_required:
        print("local_mode_not_release_ready_due_to_skips=" + ",".join(gate["gate_id"] for gate in skipped_required))
    return 0


if __name__ == "__main__":
    sys.exit(main())
