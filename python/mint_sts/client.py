"""Thin HTTP client for a running Mint Secure Token Service.

The Python package is an adapter over the Rust STS service. It does not mint,
verify, sign, introspect, or enforce token-exchange policy locally.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"
TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"


class MintStsError(Exception):
    """Base exception for Mint STS client failures."""


class StsTransportError(MintStsError):
    """The STS endpoint could not be reached or returned invalid JSON."""


class OAuthTokenExchangeError(MintStsError):
    """OAuth-shaped token exchange error returned by the STS."""

    def __init__(
        self,
        error: str,
        error_description: str | None = None,
        *,
        status_code: int | None = None,
    ) -> None:
        self.error = error
        self.error_description = error_description
        self.status_code = status_code
        message = error if error_description is None else f"{error}: {error_description}"
        super().__init__(message)


class InvalidRequest(OAuthTokenExchangeError):
    """The token-exchange request was malformed or failed grant validation."""


class InvalidClient(OAuthTokenExchangeError):
    """Client authentication failed."""


class InvalidTarget(OAuthTokenExchangeError):
    """Requested audience/resource target is not allowed."""


class InvalidScope(OAuthTokenExchangeError):
    """Requested scope is not allowed for the subject/actor/target."""


class StsUnavailable(OAuthTokenExchangeError):
    """The STS or upstream validation dependency is unavailable."""


_ERROR_TYPES = {
    "invalid_request": InvalidRequest,
    "invalid_client": InvalidClient,
    "invalid_target": InvalidTarget,
    "invalid_scope": InvalidScope,
    "temporarily_unavailable": StsUnavailable,
    "server_error": StsUnavailable,
}


@dataclass(frozen=True)
class TokenExchangeResponse:
    """Successful RFC 8693 token exchange response."""

    access_token: str
    issued_token_type: str
    token_type: str
    expires_in: int | None = None
    scope: str | None = None
    refresh_token: str | None = None
    raw: dict[str, Any] | None = None


@dataclass(frozen=True)
class MintStsClient:
    """HTTP client for the Rust Mint STS `/token` endpoint."""

    token_endpoint: str
    timeout: float = 10.0
    user_agent: str = "mint-sts-python"

    def __post_init__(self) -> None:
        if not self.token_endpoint:
            raise ValueError("token_endpoint is required")
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")

    def exchange_token(
        self,
        *,
        subject_token: str,
        subject_token_type: str = ACCESS_TOKEN_TYPE,
        audience: str | None = None,
        resource: str | None = None,
        scope: str | None = None,
        requested_token_type: str | None = None,
        actor_token: str | None = None,
        actor_token_type: str | None = None,
        client_assertion: str | None = None,
        client_assertion_type: str | None = None,
        dpop_proof: str | None = None,
    ) -> TokenExchangeResponse:
        """Call the STS with an RFC 8693 token-exchange form request."""

        if not subject_token:
            raise InvalidRequest("invalid_request", "subject_token is required")
        if bool(actor_token) != bool(actor_token_type):
            raise InvalidRequest(
                "invalid_request",
                "actor_token and actor_token_type must be provided together",
            )
        if bool(client_assertion) != bool(client_assertion_type):
            raise InvalidRequest(
                "invalid_request",
                "client_assertion and client_assertion_type must be provided together",
            )

        form: dict[str, str] = {
            "grant_type": TOKEN_EXCHANGE_GRANT_TYPE,
            "subject_token": subject_token,
            "subject_token_type": subject_token_type,
        }
        _add_optional(form, "audience", audience)
        _add_optional(form, "resource", resource)
        _add_optional(form, "scope", scope)
        _add_optional(form, "requested_token_type", requested_token_type)
        _add_optional(form, "actor_token", actor_token)
        _add_optional(form, "actor_token_type", actor_token_type)
        _add_optional(form, "client_assertion", client_assertion)
        _add_optional(form, "client_assertion_type", client_assertion_type)

        body = urlencode(form).encode("utf-8")
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": self.user_agent,
        }
        if dpop_proof is not None:
            headers["DPoP"] = dpop_proof

        request = Request(self.token_endpoint, data=body, headers=headers, method="POST")
        payload = self._send_json(request)
        return _token_exchange_response(payload)

    def _send_json(self, request: Request) -> dict[str, Any]:
        try:
            with urlopen(request, timeout=self.timeout) as response:
                status_code = response.status
                raw_body = response.read()
        except HTTPError as error:
            raw_body = error.read()
            payload = _decode_json(raw_body)
            if isinstance(payload, dict) and isinstance(payload.get("error"), str):
                _raise_oauth_error(payload, error.code)
            raise StsTransportError(f"STS HTTP {error.code}") from error
        except URLError as error:
            raise StsTransportError("STS endpoint unavailable") from error

        payload = _decode_json(raw_body)
        if not isinstance(payload, dict):
            raise StsTransportError(f"STS HTTP {status_code} returned non-object JSON")
        return payload


def _add_optional(form: dict[str, str], key: str, value: str | None) -> None:
    if value is not None:
        form[key] = value


def _decode_json(raw_body: bytes) -> Any:
    try:
        return json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise StsTransportError("STS returned invalid JSON") from error


def _raise_oauth_error(payload: dict[str, Any], status_code: int) -> None:
    error = str(payload["error"])
    description_value = payload.get("error_description")
    description = description_value if isinstance(description_value, str) else None
    error_type = _ERROR_TYPES.get(error, OAuthTokenExchangeError)
    raise error_type(error, description, status_code=status_code)


def _token_exchange_response(payload: dict[str, Any]) -> TokenExchangeResponse:
    access_token = payload.get("access_token")
    issued_token_type = payload.get("issued_token_type")
    token_type = payload.get("token_type")
    if not isinstance(access_token, str) or not access_token:
        raise StsTransportError("STS response missing access_token")
    if not isinstance(issued_token_type, str) or not issued_token_type:
        raise StsTransportError("STS response missing issued_token_type")
    if not isinstance(token_type, str) or not token_type:
        raise StsTransportError("STS response missing token_type")

    expires_in = payload.get("expires_in")
    if expires_in is not None and not isinstance(expires_in, int):
        raise StsTransportError("STS response expires_in must be an integer")

    scope = payload.get("scope")
    if scope is not None and not isinstance(scope, str):
        raise StsTransportError("STS response scope must be a string")

    refresh_token = payload.get("refresh_token")
    if refresh_token is not None and not isinstance(refresh_token, str):
        raise StsTransportError("STS response refresh_token must be a string")

    return TokenExchangeResponse(
        access_token=access_token,
        issued_token_type=issued_token_type,
        token_type=token_type,
        expires_in=expires_in,
        scope=scope,
        refresh_token=refresh_token,
        raw=dict(payload),
    )
