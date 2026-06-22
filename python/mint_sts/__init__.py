"""Python client package for Mint Secure Token Service (STS)."""

from ._native import __version__, version
from .client import (
    ACCESS_TOKEN_TYPE,
    JWT_TOKEN_TYPE,
    TOKEN_EXCHANGE_GRANT_TYPE,
    InvalidClient,
    InvalidRequest,
    InvalidScope,
    InvalidTarget,
    MintStsClient,
    MintStsError,
    OAuthTokenExchangeError,
    StsTransportError,
    StsUnavailable,
    TokenExchangeResponse,
)

__all__ = [
    "ACCESS_TOKEN_TYPE",
    "JWT_TOKEN_TYPE",
    "TOKEN_EXCHANGE_GRANT_TYPE",
    "InvalidClient",
    "InvalidRequest",
    "InvalidScope",
    "InvalidTarget",
    "MintStsClient",
    "MintStsError",
    "OAuthTokenExchangeError",
    "StsTransportError",
    "StsUnavailable",
    "TokenExchangeResponse",
    "__version__",
    "version",
]
