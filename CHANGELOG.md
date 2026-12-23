# Changelog

All notable changes to Mint Secure Token Service (STS) are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); this project is pre-1.0 and the
public surface may still change.

## [Unreleased]

### Security / conformance

- Require ML-DSA-87 for local PQC issuance, key generation and rotation (#424).
  Reject conflicting fallback settings and unsupported signing algorithms.
  The classical profile requires explicit selection. Inbound verification stays separate.
- Preserve the external issuer's trailing slash during discovery and subject
  verification. Configure `IDP_ISSUER` exactly as the provider publishes it (#413).
- Load eligible IdP signing keys from a mixed JWKS at startup and reload (#420).
  Keep the subject algorithm allowlist and the separate actor and client checks.

- **`/revoke` now verifies the token belongs to the authenticated client (#57).**
  RFC 7009 §2.1: the AS "verifies whether the token was issued to the client making
  the revocation request." Previously any authenticated client could revoke another
  client's token; now a cross-client revoke is refused with `invalid_client`.

- **Invalid subject/actor tokens now return `invalid_request`, not `invalid_grant` (#216).**
  RFC 8693 §2.2.1 requires that an invalid `subject_token`/`actor_token` (bad audience,
  issuer, lifetime, signature, or claims) produce the `invalid_request` error code.
  The endpoint previously returned `invalid_grant` for these cases. Behavioral change
  to the error-code contract for strict RFC 8693 clients.

### Added (multi-replica safety)

- **Shared revocation deny-list backend** (`STS_REVOCATION_BACKEND=memory|file`,
  `STS_REVOCATION_DIR`), mirroring the replay backend. A token revoked on one
  replica is now honored on every replica sharing the backend directory (e.g. an
  RWX volume). Closes the unbounded cross-replica propagation window that RFC 7009
  §2.1 says implementations SHOULD minimize. Revocation queries fail closed on
  backend error (RFC 7009 §2.2.1). Default remains in-process (`memory`) for
  single-replica/dev. (#62) Verified live across two replicas against a real Okta
  tenant. RFC 7009 / 7662 vendored under `docs/conformance/rfc-sources/`.

### Changed (token contents)

- **Delegation: minted `client_id` now names the authenticated OAuth client, not the actor.**
  When a delegation exchange carries a `client_assertion` authenticating a client distinct
  from the actor, the minted token's `client_id` is now that authenticated client (the actor
  is preserved in `act.sub`). Previously `client_id` reflected the actor, mislabeling the
  requesting client. Per RFC 8693 §4.3 / RFC 9068 §2.2. Same-identity requests are unchanged.
  Downstream consumers that authorize on `client_id` will now see the client where they
  previously saw the actor. (#179)

### Fixed

- **Empty `audience` now returns `invalid_target` instead of `invalid_request`**, matching the
  empty-`resource` behavior, per RFC 8693 §2.2.2 (audience and resource share the
  `invalid_target` code). Only reachable via a programmatic `ExchangeRequest`; form input maps
  an empty value to absent. (#161)

### Changed (behavior tightening)

- **Inbound actor/client assertions now honor a present `nbf` (not-before) claim.**
  An actor token or `private_key_jwt` client assertion whose `nbf` is in the future
  (beyond `CLOCK_SKEW_LEEWAY`, default 30s) is now rejected with `invalid_lifetime`
  instead of being accepted. This matches the existing subject-token behavior and
  RFC 7523 §3 item 5 ("once present, the token MUST NOT be accepted before `nbf`").
  Assertions without an `nbf` claim are unaffected. (#175)
