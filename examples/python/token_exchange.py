#!/usr/bin/env python3
"""Call a running Mint STS `/token` endpoint from the Python SDK.

This example prints only redacted evidence. It never prints bearer tokens,
actor tokens, client assertions, DPoP proofs, private keys, or raw JTI values.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import sys

from mint_sts import MintStsClient, MintStsError


def _read_secret(name: str, file_name: str) -> str | None:
    value = os.environ.get(name)
    if value:
        return value
    file_value = os.environ.get(file_name)
    if file_value:
        return Path(file_value).read_text(encoding="utf-8").strip()
    return None


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise SystemExit(f"{name} is required")
    return value


def _hash_prefix(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def main() -> int:
    subject_token = _read_secret("MINT_STS_SUBJECT_TOKEN", "MINT_STS_SUBJECT_TOKEN_FILE")
    if not subject_token:
        raise SystemExit("MINT_STS_SUBJECT_TOKEN or MINT_STS_SUBJECT_TOKEN_FILE is required")

    actor_token = _read_secret("MINT_STS_ACTOR_TOKEN", "MINT_STS_ACTOR_TOKEN_FILE")
    dpop_proof = _read_secret("MINT_STS_DPOP_PROOF", "MINT_STS_DPOP_PROOF_FILE")
    client_assertion = _read_secret(
        "MINT_STS_CLIENT_ASSERTION",
        "MINT_STS_CLIENT_ASSERTION_FILE",
    )

    client = MintStsClient(
        token_endpoint=_required("MINT_STS_TOKEN_ENDPOINT"),
        timeout=float(os.environ.get("MINT_STS_TIMEOUT", "10")),
    )

    try:
        response = client.exchange_token(
            subject_token=subject_token,
            actor_token=actor_token,
            actor_token_type=os.environ.get("MINT_STS_ACTOR_TOKEN_TYPE")
            if actor_token
            else None,
            client_assertion=client_assertion,
            client_assertion_type=os.environ.get("MINT_STS_CLIENT_ASSERTION_TYPE")
            if client_assertion
            else None,
            dpop_proof=dpop_proof,
            audience=os.environ.get("MINT_STS_AUDIENCE"),
            resource=os.environ.get("MINT_STS_RESOURCE"),
            scope=os.environ.get("MINT_STS_SCOPE"),
            requested_token_type=os.environ.get("MINT_STS_REQUESTED_TOKEN_TYPE"),
        )
    except MintStsError as error:
        print(f"mint_sts_exchange=fail error_type={type(error).__name__}", file=sys.stderr)
        return 1

    print("mint_sts_exchange=pass")
    print(f"token_type={response.token_type}")
    print(f"issued_token_type={response.issued_token_type}")
    print(f"expires_in={response.expires_in}")
    print(f"scope={response.scope}")
    print(f"access_token_sha256_16={_hash_prefix(response.access_token)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
