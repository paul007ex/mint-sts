# Mint STS Python Package

This directory contains the Python packaging lane for Mint Secure Token Service
(STS). The package name target is `mint-sts`; the import name is `mint_sts`.

The Python package is a client SDK for applications that call a running Rust
Mint STS service. It is not a Python STS implementation, not a subprocess
wrapper around `cargo` or `mint-sts-cli`, and not an HTTP server wrapper.

## Current Status

The package exposes a thin HTTP client SDK for a running Rust Mint STS service.
It does not implement an STS in Python.

Editable local development:

```bash
python -m venv .venv-mint-sts
. .venv-mint-sts/bin/activate
python -m pip install --upgrade pip
python -m pip install maturin pytest
maturin develop
python -c "import mint_sts; print(mint_sts.__version__)"
pytest python/tests
```

Clean local wheel install:

```bash
. .venv-mint-sts/bin/activate
maturin build --out dist

cd /tmp
python3 -m venv /tmp/mint-sts-wheel-venv
. /tmp/mint-sts-wheel-venv/bin/activate
python -m pip install --upgrade pip
python -m pip install /path/to/mint-sts/dist/mint_sts-0.1.0-*.whl pytest
python -c "import mint_sts; print(mint_sts.__version__)"
python -m pytest -q --import-mode=importlib /path/to/mint-sts/python/tests
```

Single-command local package proof:

```bash
python3 scripts/check_python_package.py
```

The script builds a local wheel, checks the package metadata rendering, verifies
that typed package files are present in the wheel, installs the wheel into a
fresh virtual environment from outside the source tree, and runs the Python
client tests against the installed package.

Token exchange is an HTTP call to the Rust service:

```python
from mint_sts import JWT_TOKEN_TYPE, MintStsClient

client = MintStsClient(token_endpoint="https://sts.example.com/token", timeout=10)
response = client.exchange_token(
    subject_token=subject_token,
    actor_token=actor_token,
    actor_token_type=JWT_TOKEN_TYPE,
    audience="api://orders",
    scope="orders.read",
)
print(response.access_token)
```

## Publication

Do not publish this package to PyPI or TestPyPI from this implementation pass.
Public index publication is a later release decision after local wheel build,
clean install, import, and smoke tests pass.

## Design Rules

- Rust remains the STS service and security boundary.
- Python must not reimplement token exchange, signing, verification, replay,
  DPoP, or policy.
- Python must not shell out to `cargo`, `mint-sts-cli`, or a local HTTP server
  for core library behavior.
- All endpoint, issuer, audience, token, and client-auth values must be explicit.
- Platform support is claimed only after wheel build and clean install proof.
