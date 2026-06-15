# Changelog

All notable changes to QuMint STS are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); this project is pre-1.0 and the
public surface may still change.

## [Unreleased]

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
