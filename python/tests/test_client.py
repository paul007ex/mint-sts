from __future__ import annotations

import hashlib

import pytest

import mint_sts
from mint_sts.client import _raise_oauth_error, _token_exchange_response


def test_token_exchange_response_preserves_success_payload() -> None:
    response = _token_exchange_response(
        {
            "access_token": "scoped-token",
            "issued_token_type": mint_sts.JWT_TOKEN_TYPE,
            "token_type": "DPoP",
            "expires_in": 60,
            "scope": "orders.read inventory.read",
            "refresh_token": "refresh-token",
            "extra_field": "preserved",
        }
    )

    assert response.access_token == "scoped-token"
    assert response.issued_token_type == mint_sts.JWT_TOKEN_TYPE
    assert response.token_type == "DPoP"
    assert response.expires_in == 60
    assert response.scope == "orders.read inventory.read"
    assert response.refresh_token == "refresh-token"
    assert response.raw is not None
    assert response.raw["extra_field"] == "preserved"


@pytest.mark.parametrize(
    "payload",
    [
        {"issued_token_type": mint_sts.ACCESS_TOKEN_TYPE, "token_type": "Bearer"},
        {
            "access_token": "scoped-token",
            "issued_token_type": mint_sts.ACCESS_TOKEN_TYPE,
            "token_type": "Bearer",
            "expires_in": "300",
        },
        {
            "access_token": "scoped-token",
            "issued_token_type": mint_sts.ACCESS_TOKEN_TYPE,
            "token_type": "Bearer",
            "scope": ["orders.read"],
        },
        {
            "access_token": "scoped-token",
            "issued_token_type": mint_sts.ACCESS_TOKEN_TYPE,
            "token_type": "Bearer",
            "refresh_token": 1,
        },
    ],
)
def test_malformed_success_response_is_transport_error(payload: dict[str, object]) -> None:
    with pytest.raises(mint_sts.StsTransportError):
        _token_exchange_response(payload)


def test_actor_token_type_pair_is_validated_before_http() -> None:
    client = mint_sts.MintStsClient("https://sts.example.com/token")

    with pytest.raises(mint_sts.InvalidRequest) as exc:
        client.exchange_token(subject_token="subject-token", actor_token="actor-token")

    assert exc.value.error == "invalid_request"
    assert exc.value.error_description == "actor_token and actor_token_type must be provided together"


def test_actor_token_type_without_actor_token_is_validated_before_http() -> None:
    client = mint_sts.MintStsClient("https://sts.example.com/token")

    with pytest.raises(mint_sts.InvalidRequest) as exc:
        client.exchange_token(
            subject_token="subject-token",
            actor_token_type=mint_sts.JWT_TOKEN_TYPE,
        )

    assert exc.value.error == "invalid_request"
    assert exc.value.error_description == "actor_token and actor_token_type must be provided together"


def test_client_assertion_pair_is_validated_before_http() -> None:
    client = mint_sts.MintStsClient("https://sts.example.com/token")

    with pytest.raises(mint_sts.InvalidRequest):
        client.exchange_token(
            subject_token="subject-token",
            client_assertion="client-assertion-jwt",
        )


def test_subject_token_is_required_before_http() -> None:
    client = mint_sts.MintStsClient("https://sts.example.com/token")

    with pytest.raises(mint_sts.InvalidRequest):
        client.exchange_token(subject_token="")


@pytest.mark.parametrize(
    ("oauth_error", "expected_type"),
    [
        ("invalid_request", mint_sts.InvalidRequest),
        ("invalid_client", mint_sts.InvalidClient),
        ("invalid_target", mint_sts.InvalidTarget),
        ("invalid_scope", mint_sts.InvalidScope),
        ("server_error", mint_sts.StsUnavailable),
        ("temporarily_unavailable", mint_sts.StsUnavailable),
        ("unsupported_token_type", mint_sts.OAuthTokenExchangeError),
    ],
)
def test_oauth_error_classes(
    oauth_error: str,
    expected_type: type[mint_sts.OAuthTokenExchangeError],
) -> None:
    with pytest.raises(expected_type) as exc:
        _raise_oauth_error(
            {"error": oauth_error, "error_description": "rejected"},
            400,
        )

    assert exc.value.error == oauth_error
    assert exc.value.error_description == "rejected"
    assert exc.value.status_code == 400


def test_transport_error_does_not_include_token() -> None:
    client = mint_sts.MintStsClient("http://127.0.0.1:9/token", timeout=0.1)

    with pytest.raises(mint_sts.StsTransportError) as exc:
        client.exchange_token(subject_token="secret-subject-token")

    assert "secret-subject-token" not in str(exc.value)
    assert "secret-subject-token" not in repr(exc.value)


def test_token_hash_prefix_helper_shape() -> None:
    token = "scoped-token"
    assert hashlib.sha256(token.encode("utf-8")).hexdigest()[:16] == "16d56c41fff8b01d"
