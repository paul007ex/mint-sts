#!/usr/bin/env python3
"""Run Terraform with redacted diagnostics for secret-bearing plans.

Terraform can echo variable-file source context in diagnostics. If a one-line
JSON tfvars file contains both a malformed non-secret value and neighboring
secret values, raw Terraform output can disclose those neighbors. This wrapper
captures Terraform output and prints only redacted text.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys


SENSITIVE_KEYS = (
    "obo_sts_private_key_json",
    "actor_jwks_json",
    "client_jwks_json",
    "idp_jwks_json",
    "sts_redis_url",
    "sts_redis_tls_ca_pem",
    "sts_redis_tls_client_cert_pem",
    "sts_redis_tls_client_key_pem",
    "MINT_STS_LIVE_SUBJECT_TOKEN",
    "MINT_STS_LIVE_ACTOR_TOKEN",
    "MINT_STS_LIVE_CLIENT_ASSERTION",
    "MINT_STS_LIVE_DPOP_PROOF",
)

SECRET_SENTINELS = (
    "PRIVATE",
    "SECRET",
    "TOKEN",
    "ASSERTION",
    "PASSWORD",
    "BEARER",
)


def redact_text(text: str) -> str:
    redacted = text

    redacted = re.sub(
        r"-----BEGIN [^-]+-----.*?-----END [^-]+-----",
        "<redacted-pem>",
        redacted,
        flags=re.DOTALL,
    )
    redacted = re.sub(
        r"\b(redis|rediss)://[^@\s'\"<>]+@",
        r"\1://<redacted>@",
        redacted,
    )
    redacted = re.sub(
        r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
        "<redacted-jwt>",
        redacted,
    )

    for key in SENSITIVE_KEYS:
        key_pattern = re.escape(key)
        redacted = re.sub(
            rf'("{key_pattern}"\s*:\s*)"([^"\\]|\\.)*"',
            rf'\1"<redacted>"',
            redacted,
        )
        redacted = re.sub(
            rf"(\b{key_pattern}\b\s*=\s*)\"([^\"\\]|\\.)*\"",
            rf'\1"<redacted>"',
            redacted,
        )
        redacted = re.sub(
            rf"(\b{key_pattern}\b\s*=\s*)\S+",
            rf"\1<redacted>",
            redacted,
        )

    for sentinel in SECRET_SENTINELS:
        redacted = redacted.replace(sentinel, "<redacted>")

    safe_lines = []
    for line in redacted.splitlines():
        if any(key in line for key in SENSITIVE_KEYS):
            safe_lines.append("<redacted terraform diagnostic line containing sensitive tfvar key>")
        else:
            safe_lines.append(line)
    return "\n".join(safe_lines)


def run_self_test() -> int:
    sample = (
        'Error: invalid value on one line {"target_policy_json":"bad",'
        '"obo_sts_private_key_json":"PRIVATE-JWK-SECRET",'
        '"actor_jwks_json":"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIn0.sig",'
        '"sts_redis_url":"rediss://user:PASSWORD@redis.example:6380/0",'
        '"sts_redis_tls_client_key_pem":"-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"}'
    )
    output = redact_text(sample)
    forbidden = [
        "PRIVATE-JWK-SECRET",
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIn0.sig",
        "user:PASSWORD",
        "BEGIN PRIVATE KEY",
        "abc",
        "obo_sts_private_key_json",
        "sts_redis_tls_client_key_pem",
    ]
    leaked = [value for value in forbidden if value in output]
    if leaked:
        print("terraform_plan_redacted_self_test=fail")
        for value in leaked:
            print(f"- leaked sentinel: {value}")
        return 1
    print("terraform_plan_redacted_self_test=pass")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run redaction self-test")
    parser.add_argument(
        "terraform_args",
        nargs=argparse.REMAINDER,
        help="Terraform command and arguments after --, for example -- terraform plan ...",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    terraform_args = args.terraform_args
    if terraform_args and terraform_args[0] == "--":
        terraform_args = terraform_args[1:]
    if not terraform_args:
        parser.error("terraform command is required after --")

    result = subprocess.run(terraform_args, text=True, capture_output=True, check=False)
    combined = "\n".join(part for part in (result.stdout, result.stderr) if part)
    print(f"terraform_plan_redacted_result={'pass' if result.returncode == 0 else 'fail'}")
    print(f"terraform_plan_redacted_rc={result.returncode}")
    if combined:
        print(redact_text(combined).rstrip())
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
