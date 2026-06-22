# Conformance Index

The current Mint Secure Token Service (STS) RFC 8693 token-exchange conformance source of truth is:

- `rfc8693-token-exchange-matrix.csv`

The matrix is release-gated by:

- `python3 scripts/check_rfc8693_matrix.py`
- `python3 scripts/security_audit_loop.py`

Historical generated reports and older CSV audits were moved to `archive/`.
They are retained for traceability but are not current release evidence.

For current product claims, use scoped profile language:

> Mint Secure Token Service (STS) implements a production RFC 8693 token-exchange profile for
> supported access-token exchanges.

Do not use unqualified "fully compliant" language unless the supported profile,
unsupported rows, out-of-scope rows, and external evidence are all named.
