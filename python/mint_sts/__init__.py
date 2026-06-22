"""Python client package for Mint Secure Token Service (STS).

This package currently exposes import/version metadata only. Token exchange
support will be added as a client SDK for calling the running Rust STS service
over RFC 8693 HTTP.
"""

from ._native import __version__, version

__all__ = ["__version__", "version"]
