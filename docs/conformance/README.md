# Mint Secure Token Service (STS) Conformance

This directory separates current executable conformance evidence from historical
audit snapshots.

## Current Source Of Truth

`rfc8693-token-exchange-matrix.csv` is the current RFC 8693 token-exchange
profile matrix for Mint Secure Token Service (STS).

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

> Mint Secure Token Service (STS) implements a production RFC 8693 token-exchange profile for
> supported access-token exchanges, with executable conformance coverage for
> supported behavior and explicit unsupported/out-of-scope rows for features
> outside the product profile.

Avoid unqualified claims such as "fully RFC 8693 compliant" unless the supported
profile, unsupported token types, resource-server boundary, and external evidence
are stated in the same context.

## Current Supporting Files

- `rfc8693-token-exchange-matrix.csv` - current executable RFC 8693 matrix.
- `live-okta-obo-lab.md` - live-tenant OBO lab shape for Okta-backed subject
  tokens, actor assertions, introspection, revocation, negative paths, and DPoP.
- `TESTER-QUICKSTART.md` - tester workflow notes for running and recording a
  redacted live or local conformance pass.
- `AUDIT-TEMPLATE-GUIDE.md` - audit-writing guidance for turning matrix rows,
  test output, and live evidence into reviewable evidence.
- `RFC-6749-PARTY-DEFINITIONS.md` - party-role definitions for audit language.
- `rfc-sources/` - vendored RFC source text used for normative citations.

## Historical Snapshots

Historical audit snapshots are not current release evidence. Keep stale dated
reports out of the tracked product tree unless a release needs them as an
explicit artifact. Current conformance is measured by
`rfc8693-token-exchange-matrix.csv` and the validation commands below.

## Validation

Run:

```bash
python3 scripts/check_rfc8693_matrix.py
python3 scripts/security_audit_loop.py
```

For behavior changes, also run the relevant Rust tests named in the matrix.
