__version__: str

def version() -> str: ...

ACCESS_TOKEN_TYPE: str
JWT_TOKEN_TYPE: str
TOKEN_EXCHANGE_GRANT_TYPE: str

class MintStsError(Exception): ...
class StsTransportError(MintStsError): ...

class OAuthTokenExchangeError(MintStsError):
    error: str
    error_description: str | None
    status_code: int | None

class InvalidRequest(OAuthTokenExchangeError): ...
class InvalidClient(OAuthTokenExchangeError): ...
class InvalidTarget(OAuthTokenExchangeError): ...
class InvalidScope(OAuthTokenExchangeError): ...
class StsUnavailable(OAuthTokenExchangeError): ...

class TokenExchangeResponse:
    access_token: str
    issued_token_type: str
    token_type: str
    expires_in: int | None
    scope: str | None
    refresh_token: str | None
    raw: dict[str, object] | None

class MintStsClient:
    token_endpoint: str
    timeout: float
    user_agent: str
    def __init__(
        self,
        token_endpoint: str,
        timeout: float = 10.0,
        user_agent: str = "mint-sts-python",
    ) -> None: ...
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
    ) -> TokenExchangeResponse: ...
