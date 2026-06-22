"""Python adapter for Mint Secure Token Service (STS).

This package currently exposes import/version metadata only. Token exchange
bindings will be added after the Rust transport-neutral API is ready for the
Python boundary.
"""

from ._native import __version__, version

__all__ = ["__version__", "version"]
