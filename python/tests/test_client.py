from __future__ import annotations

from io import BytesIO
import json
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs

import pytest

import mint_sts
import mint_sts.client as client_module


class _Response:
    status = 200

    def __init__(self, payload: dict[str, object] | bytes) -> None:
        self._body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()

    def __enter__(self) -> "_Response":
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def read(self) -> bytes:
        return self._body


def test_exchange_token_posts_rfc8693_form(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def fake_urlopen(request: object, *, timeout: float) -> _Response:
        seen["url"] = request.full_url
        seen["timeout"] = timeout
        seen["headers"] = dict(request.header_items())
        seen["form"] = parse_qs(request.data.decode())
        return _Response(
            {
                "access_token": "scoped-token",
                "issued_token_type": mint_sts.ACCESS_TOKEN_TYPE,
                "token_type": "Bearer",
                "expires_in": 300,
                "scope": "orders.read",
            }
        )

    monkeypatch.setattr(client_module, "urlopen", fake_urlopen)

    client = mint_sts.MintStsClient("https://sts.example.com/token", timeout=2)
    response = client.exchange_token(
        subject_token="subject-token",
        actor_token="actor-token",
        actor_token_type=mint_sts.JWT_TOKEN_TYPE,
        audience="api://orders",
        scope="orders.read",
    )

    assert response.access_token == "scoped-token"
    assert response.token_type == "Bearer"
    assert response.expires_in == 300
    assert seen["url"] == "https://sts.example.com/token"
    assert seen["timeout"] == 2
    assert seen["headers"]["Content-type"] == "application/x-www-form-urlencoded"
    assert seen["form"] == {
        "grant_type": [mint_sts.TOKEN_EXCHANGE_GRANT_TYPE],
        "subject_token": ["subject-token"],
        "subject_token_type": [mint_sts.ACCESS_TOKEN_TYPE],
        "actor_token": ["actor-token"],
        "actor_token_type": [mint_sts.JWT_TOKEN_TYPE],
        "audience": ["api://orders"],
        "scope": ["orders.read"],
    }


def test_actor_token_type_pair_is_validated_before_http(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail_urlopen(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("HTTP must not be called for malformed input")

    monkeypatch.setattr(client_module, "urlopen", fail_urlopen)
    client = mint_sts.MintStsClient("https://sts.example.com/token")

    with pytest.raises(mint_sts.InvalidRequest):
        client.exchange_token(subject_token="subject-token", actor_token="actor-token")


def test_oauth_error_maps_to_typed_exception(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(*_args: object, **_kwargs: object) -> object:
        body = json.dumps(
            {"error": "invalid_target", "error_description": "target is not allowed"}
        ).encode()
        raise HTTPError("https://sts.example.com/token", 400, "bad request", {}, BytesIO(body))

    monkeypatch.setattr(client_module, "urlopen", fake_urlopen)
    client = mint_sts.MintStsClient("https://sts.example.com/token")

    with pytest.raises(mint_sts.InvalidTarget) as exc:
        client.exchange_token(subject_token="subject-token", audience="api://blocked")

    assert exc.value.error == "invalid_target"
    assert exc.value.status_code == 400


def test_transport_error_does_not_include_token(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(*_args: object, **_kwargs: object) -> object:
        raise URLError("connection refused")

    monkeypatch.setattr(client_module, "urlopen", fake_urlopen)
    client = mint_sts.MintStsClient("https://sts.example.com/token")

    with pytest.raises(mint_sts.StsTransportError) as exc:
        client.exchange_token(subject_token="secret-subject-token")

    assert "secret-subject-token" not in str(exc.value)
    assert "secret-subject-token" not in repr(exc.value)


def test_non_json_response_is_transport_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(*_args: object, **_kwargs: object) -> _Response:
        return _Response(b"not-json")

    monkeypatch.setattr(client_module, "urlopen", fake_urlopen)
    client = mint_sts.MintStsClient("https://sts.example.com/token")

    with pytest.raises(mint_sts.StsTransportError):
        client.exchange_token(subject_token="subject-token")


def test_malformed_success_response_is_transport_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_urlopen(*_args: object, **_kwargs: object) -> _Response:
        return _Response({"token_type": "Bearer"})

    monkeypatch.setattr(client_module, "urlopen", fake_urlopen)
    client = mint_sts.MintStsClient("https://sts.example.com/token")

    with pytest.raises(mint_sts.StsTransportError):
        client.exchange_token(subject_token="subject-token")
