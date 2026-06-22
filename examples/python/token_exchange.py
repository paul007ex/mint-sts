#!/usr/bin/env python3
"""Call a running Mint STS `/token` endpoint from the Python SDK.

This example prints only redacted evidence. It never prints bearer tokens,
actor tokens, client assertions, DPoP proofs, private keys, or raw JTI values.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import sys

from mint_sts import MintStsClient, MintStsError, OAuthTokenExchangeError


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


def _required_when_present(value: str | None, required_name: str, *, because: str) -> str | None:
    if value is None:
        return None
    required_value = os.environ.get(required_name)
    if not required_value:
        raise SystemExit(f"{required_name} is required when {because}")
    return required_value


def _hash_prefix(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def _b64url_json(segment: str) -> dict[str, object]:
    padded = segment + "=" * (-len(segment) % 4)
    decoded = json.loads(base64.urlsafe_b64decode(padded))
    if not isinstance(decoded, dict):
        raise ValueError("JWT segment did not decode to a JSON object")
    return decoded


def _print_access_token_summary(access_token: str) -> None:
    header_segment, payload_segment, _signature_segment = access_token.split(".", 2)
    header = _b64url_json(header_segment)
    claims = _b64url_json(payload_segment)
    act = claims.get("act") if isinstance(claims.get("act"), dict) else {}
    cnf = claims.get("cnf") if isinstance(claims.get("cnf"), dict) else {}

    print(f"access_token_sha256_16={_hash_prefix(access_token)}")
    print(f"jwt_alg={header.get('alg')}")
    print(f"jwt_typ={header.get('typ')}")
    print(f"iss={claims.get('iss')}")
    print("aud=" + json.dumps(claims.get("aud")))
    print(f"scope_claim={claims.get('scope')}")
    print(f"subject_sha256_16={_hash_prefix(str(claims.get('sub', '')))}")
    print(f"act_sub={act.get('sub') if isinstance(act, dict) else None}")
    print(f"client_id={claims.get('client_id')}")
    print(f"cnf_jkt_present={str(bool(cnf.get('jkt'))).lower() if isinstance(cnf, dict) else 'false'}")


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
    actor_token_type = _required_when_present(
        actor_token,
        "MINT_STS_ACTOR_TOKEN_TYPE",
        because="MINT_STS_ACTOR_TOKEN or MINT_STS_ACTOR_TOKEN_FILE is set",
    )
    client_assertion_type = _required_when_present(
        client_assertion,
        "MINT_STS_CLIENT_ASSERTION_TYPE",
        because="MINT_STS_CLIENT_ASSERTION or MINT_STS_CLIENT_ASSERTION_FILE is set",
    )

    client = MintStsClient(
        token_endpoint=_required("MINT_STS_TOKEN_ENDPOINT"),
        timeout=float(os.environ.get("MINT_STS_TIMEOUT", "10")),
    )

    try:
        response = client.exchange_token(
            subject_token=subject_token,
            actor_token=actor_token,
            actor_token_type=actor_token_type,
            client_assertion=client_assertion,
            client_assertion_type=client_assertion_type,
            dpop_proof=dpop_proof,
            audience=os.environ.get("MINT_STS_AUDIENCE"),
            resource=os.environ.get("MINT_STS_RESOURCE"),
            scope=os.environ.get("MINT_STS_SCOPE"),
            requested_token_type=os.environ.get("MINT_STS_REQUESTED_TOKEN_TYPE"),
        )
    except OAuthTokenExchangeError as error:
        print(
            "mint_sts_exchange=fail "
            f"error_type={type(error).__name__} "
            f"oauth_error={error.error} "
            f"status_code={error.status_code}",
            file=sys.stderr,
        )
        return 1
    except MintStsError as error:
        print(f"mint_sts_exchange=fail error_type={type(error).__name__}", file=sys.stderr)
        return 1

    print("mint_sts_exchange=pass")
    print(f"token_type={response.token_type}")
    print(f"issued_token_type={response.issued_token_type}")
    print(f"expires_in={response.expires_in}")
    print(f"scope={response.scope}")
    _print_access_token_summary(response.access_token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
