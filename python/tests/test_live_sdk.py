from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

import mint_sts


def _env(name: str) -> str | None:
    value = os.environ.get(name)
    return value if value else None


def _secret(name: str) -> str | None:
    value = _env(name)
    if value:
        return value
    file_path = _env(f"{name}_FILE")
    if file_path:
        return Path(file_path).read_text(encoding="utf-8").strip()
    return None


def test_live_python_sdk_calls_real_sts_when_configured() -> None:
    token_endpoint = _env("MINT_STS_LIVE_TOKEN_ENDPOINT")
    subject_token = _secret("MINT_STS_LIVE_SUBJECT_TOKEN")
    if token_endpoint is None or subject_token is None:
        pytest.skip(
            "set MINT_STS_LIVE_TOKEN_ENDPOINT and MINT_STS_LIVE_SUBJECT_TOKEN_FILE"
        )

    client = mint_sts.MintStsClient(token_endpoint=token_endpoint, timeout=10)
    response = client.exchange_token(
        subject_token=subject_token,
        subject_token_type=_env("MINT_STS_LIVE_SUBJECT_TOKEN_TYPE") or mint_sts.ACCESS_TOKEN_TYPE,
        actor_token=_secret("MINT_STS_LIVE_ACTOR_TOKEN"),
        actor_token_type=_env("MINT_STS_LIVE_ACTOR_TOKEN_TYPE"),
        client_assertion=_secret("MINT_STS_LIVE_CLIENT_ASSERTION"),
        client_assertion_type=_env("MINT_STS_LIVE_CLIENT_ASSERTION_TYPE"),
        dpop_proof=_secret("MINT_STS_LIVE_DPOP_PROOF"),
        audience=_env("MINT_STS_LIVE_AUDIENCE"),
        resource=_env("MINT_STS_LIVE_RESOURCE"),
        scope=_env("MINT_STS_LIVE_SCOPE"),
        requested_token_type=_env("MINT_STS_LIVE_REQUESTED_TOKEN_TYPE"),
    )

    assert response.access_token
    assert response.issued_token_type
    assert response.token_type
    assert hashlib.sha256(response.access_token.encode("utf-8")).hexdigest()[:16]
