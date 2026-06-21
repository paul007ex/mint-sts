# QuMint STS Conformance

This directory separates current executable conformance evidence from historical
audit snapshots.

## Current Source Of Truth

`rfc8693-token-exchange-matrix.csv` is the current RFC 8693 token-exchange
profile matrix for QuMint STS.

It is executable:

- Implemented rows must name a real Rust test and command.
- Unsupported, out-of-scope, and external-evidence rows must carry rationale.
- Required RFC 8693 profile areas must be represented, including subject,
  actor, client authentication, target, scope, `act`, `may_act`, response,
  error, replay, and unsupported token-type boundaries.
- `python3 scripts/check_rfc8693_matrix.py` validates the matrix.
- `python3 scripts/security_audit_loop.py` runs the matrix check as a required
  gate.

Use this wording in release notes and product docs:

> QuMint STS implements a production RFC 8693 token-exchange profile for
> supported access-token exchanges, with executable conformance coverage for
> supported behavior and explicit unsupported/out-of-scope rows for features
> outside the product profile.

Avoid unqualified claims such as "fully RFC 8693 compliant" unless the supported
profile, unsupported token types, resource-server boundary, and external evidence
are stated in the same context.

## Current Supporting Files

- `rfc8693-token-exchange-matrix.csv` - current executable RFC 8693 matrix.
- `rfc-curl-conformance-pack.md` - curl-oriented conformance notes. Treat as a
  lab aid; verify it against the executable matrix before release use.
- `TESTER-QUICKSTART.md` - tester workflow notes.
- `AUDIT-TEMPLATE-GUIDE.md` - audit-writing guidance. Some examples may be
  historical and should be checked against current source paths.
- `RFC-6749-PARTY-DEFINITIONS.md` - party-role definitions for audit language.
- `rfc-sources/` - vendored RFC source text used for normative citations.

## Archive

Historical audit snapshots live under `archive/`. They are retained for
traceability only and are not current release evidence.

Archived files include:

- `archive/INDEX-2026-06-15.md`
- `archive/RFC_CONFORMANCE_MASTER_SUMMARY-2026-06-15.csv`
- `archive/RFC_CONFORMANCE_RS_VS_PYTHON-2026-06-15.csv`
- `archive/rfc-conformance-report-2026-06-15.csv`

These snapshots contain stale file paths, older bug status, and broad compliance
percentages. Do not use them to rate current conformance without re-auditing
against the current code and `rfc8693-token-exchange-matrix.csv`.

## Validation

Run:

```bash
python3 scripts/check_rfc8693_matrix.py
python3 scripts/security_audit_loop.py
```

For behavior changes, also run the relevant Rust tests named in the matrix.
