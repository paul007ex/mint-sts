# Changelog

All notable changes to QuMint STS are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); this project is pre-1.0 and the
public surface may still change.

## [Unreleased]

### Changed (behavior tightening)

- **Inbound actor/client assertions now honor a present `nbf` (not-before) claim.**
  An actor token or `private_key_jwt` client assertion whose `nbf` is in the future
  (beyond `CLOCK_SKEW_LEEWAY`, default 30s) is now rejected with `invalid_lifetime`
  instead of being accepted. This matches the existing subject-token behavior and
  RFC 7523 §3 item 5 ("once present, the token MUST NOT be accepted before `nbf`").
  Assertions without an `nbf` claim are unaffected. (#175)
