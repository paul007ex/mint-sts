# Documentation

This directory is the current documentation set for Mint Secure Token Service
(STS). It is intended for engineers, architects, testers, and operators who need
to understand what the product does, how it is deployed, and what evidence is
required before release claims are made.

## Current Sections

| Directory | Purpose |
| --- | --- |
| [`architecture/`](architecture/) | Product boundary, crate ownership, signing, replay/revocation state, and deployment architecture. |
| [`conformance/`](conformance/) | RFC 8693 profile matrix, tester guidance, curl-oriented lab notes, and vendored RFC source text. |
| [`operations/`](operations/) | Runbooks for deployment, release evidence, gateway integration, and cloud roadmap items. |
| [`reference/`](reference/) | Current endpoint, claim, config, error, and non-goal inventory. |

## Documentation Rules

- Treat the executable RFC matrix as the source of truth for conformance claims.
- Keep local fixtures, deterministic contract tests, and real-tenant release
  evidence clearly separated.
- Do not claim distribution channels, hosted artifacts, KMS/HSM custody, Python
  packaging, or multi-replica production readiness until the implementation and
  validation evidence exist.
- Do not include raw bearer tokens, assertions, private keys, DPoP proofs,
  Authorization headers, raw JWTs, raw `jti` values, tenant secrets, or
  unredacted logs in docs or evidence.

Historical planning notes that are no longer current product documentation belong
under ignored `archive/`, not in this active documentation tree.
