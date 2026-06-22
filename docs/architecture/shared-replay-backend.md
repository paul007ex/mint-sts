# Shared Replay And Revocation State Contract

This page defines the backend-independent state contract for replay and
revocation. It is the shared contract for memory, file-backed, and
Redis/Valkey-backed replay and revocation implementations.

## Problem

Token minting is stateless, but replay and revocation are not:

- replay records actor assertions, client assertions, and DPoP proof `jti`
  values as single-use;
- revocation records STS-issued token deny-list state for `/revoke` and
  `/introspect`.

In-memory stores are correct only inside one process. A multi-replica fleet must
share both replay and revocation state, or it silently weakens security:

- the same actor token or client assertion can be accepted once per replica;
- the same DPoP proof can be accepted once per replica;
- a token revoked on one replica remains active on replicas that did not see the
  revoke.

## Ownership Boundary

`sts-replay` owns the shared-state traits and local/file implementations:

```text
ReplayStore
  check_and_record(key, exp, now) -> ok | replay_detected | backend_error

RevocationStore
  revoke(key, exp, now, max_seen) -> ok | backend_error
  is_revoked(key, now) -> true | false | backend_error
```

`sts-http` may select and call these stores during bootstrap and request
handling, but it must not own backend-specific state semantics.

Future networked stores should preserve this ownership boundary. If a backend is
async, either make the HTTP path async at the store boundary or isolate blocking
network I/O behind a small bounded executor. Do not block the Tokio runtime on
network I/O.

## Backend Primitive Contract

Replay needs one atomic first-writer-wins operation with TTL:

```text
put_if_absent(key, ttl) -> inserted | already_exists | backend_error
```

Mapping:

- `inserted`: first use; continue the exchange;
- `already_exists`: replay detected; reject the exchange as an OAuth error;
- `backend_error`: fail closed as service unavailable.

Revocation needs idempotent put plus fail-closed lookup:

```text
put(key, ttl) -> stored | backend_error
exists(key) -> true | false | backend_error
```

Mapping:

- `put stored`: revoke request accepted;
- `exists true`: introspection returns inactive;
- `exists false`: continue normal token checks;
- `backend_error`: fail closed. For introspection/resource validation, treat the
  token as inactive or unavailable rather than active.

## TTL Rules

Backend TTLs are derived from validated protocol timestamps. Stores must not
extend security state beyond the relevant credential lifetime.

- Actor/client assertions: retain until assertion `exp` plus accepted clock
  leeway if the caller included that leeway in `exp`.
- DPoP proofs: retain until the proof replay retention point selected by the
  DPoP layer. The current contract is based on the proof `iat` plus leeway.
- Revoked STS access tokens: retain until the minted token `exp`.
- Expired state may be swept lazily.
- Invalid or non-positive TTL is a backend error and must fail closed.

## Keying And Privacy

State keys must be fixed-size, namespaced, and safe for backend logs,
observability, backup listings, and shell evidence.

Do not store these raw values in keys, filenames, values, logs, or metrics:

- bearer tokens;
- subject tokens;
- actor tokens;
- client assertions;
- DPoP proofs;
- raw `jti`;
- raw `sub`, actor, client, or subject identifiers;
- private key material;
- full public JWK documents.

Recommended logical key shape before backend-specific hashing or encoding:

```text
<prefix>:<issuer_hash>:replay:<kind>:<key_hash>
<prefix>:<issuer_hash>:revoked:<token_hash_or_jti_hash>
```

Where:

- `prefix` is deployment-owned, for example `mint-sts`;
- `issuer_hash` is a digest of the STS issuer that owns the state;
- `kind` is one of `actor`, `client`, or `dpop`;
- `key_hash` is a digest of the replay namespace plus caller-controlled token
  identity material;
- revocation uses a digest of the minted token `jti` when available, or a digest
  of the token if a `jti` cannot be safely extracted.

File-backed stores currently hash the caller-controlled key before it becomes a
filename:

```text
replay filename    = sha256("sts-replay-file-v1" || NUL || replay_key) + ".jti"
revocation file    = sha256("sts-revocation-file-v1" || NUL || key) + ".rev"
file contents      = expiration timestamp
```

Redis/Valkey should still hash sensitive key parts before sending the command.
The backend key can reveal deployment prefix, STS issuer hash, and state class;
it must not reveal tenant subject, actor, client, proof, assertion, or token
material.

## Fail-Closed Semantics

Backend errors are security-control errors, not cache misses.

Replay:

- backend unavailable: reject the exchange;
- timeout: reject the exchange;
- ambiguous write result: reject the exchange;
- invalid TTL: reject the exchange;
- capacity exhausted: reject the exchange;
- successful first write: continue;
- existing unexpired key: reject as replay.

Revocation:

- backend unavailable during revoke: fail the revoke request with a server-side
  error rather than pretending the token was recorded;
- backend unavailable during introspection or resource validation: return
  inactive/unavailable, never active;
- timeout or ambiguous lookup: treat as backend error;
- capacity exhausted: fail closed;
- existing unexpired revoke marker: inactive.

Readiness:

- if a deployment declares shared state required, readiness must fail when the
  shared backend is unavailable;
- startup should fail when the selected required backend cannot be initialized;
- there must be no silent memory fallback when a shared backend is configured.

## Deployment Modes

Single process or local development:

```text
STS_REPLAY_BACKEND=memory
STS_REVOCATION_BACKEND=memory
replicas=1
```

Reference single-replica Kubernetes:

```text
STS_REPLAY_BACKEND=memory
STS_REVOCATION_BACKEND=memory
replicas=1
```

Shared file-backed proof mode:

```text
STS_REPLAY_BACKEND=file
STS_REPLAY_DIR=/var/lib/mint-sts/replay
STS_REVOCATION_BACKEND=file
STS_REVOCATION_DIR=/var/lib/mint-sts/revocation
```

The file backend requires a real shared POSIX/RWX volume when more than one
replica participates. Per-pod volumes are not shared state.

Feature-gated Redis/Valkey shared-state mode:

```text
# binary built with Cargo feature: redis-state
STS_REPLAY_BACKEND=redis
STS_REVOCATION_BACKEND=redis
STS_REDIS_URL=rediss://...
STS_REDIS_KEY_PREFIX=mint-sts
STS_REDIS_REQUIRE_TLS=true
```

Credentials for Redis/Valkey belong in Secrets, not ConfigMaps.

## Redis/Valkey Command Mapping

Replay:

```text
SET <key> 1 EX <ttl_seconds> NX
```

Expected mapping:

- command returns success: first use accepted;
- command returns nil/not-set: replay detected;
- command timeout, unavailable backend, invalid response, or invalid TTL: fail
  closed.

Revocation:

```text
SET <key> 1 EX <ttl_seconds>
EXISTS <key>
```

Expected mapping:

- `SET` success: token revoked;
- `EXISTS == 1`: token inactive;
- `EXISTS == 0`: no revoke marker;
- command timeout, unavailable backend, invalid response, or invalid TTL: fail
  closed.

## Acceptance Criteria For Redis/Valkey Shared State

The Redis/Valkey implementation must prove:

- first replay insert succeeds;
- second replay insert with the same key fails across two logical STS replicas;
- actor assertion replay, client assertion replay, and DPoP replay all use the
  shared backend;
- backend errors fail closed and are distinguishable from replay hits;
- revoke on one logical replica makes introspection inactive on another logical
  replica;
- revocation backend errors never make a token look active;
- no memory fallback occurs when Redis/Valkey is configured and required;
- readiness fails when required shared state is unavailable;
- generated backend keys do not contain raw tokens, assertions, proofs, raw
  `jti`, raw subject, actor, or client identifiers;
- logs and test evidence redact tokens, assertions, private key material, and
  raw replay identifiers.

## Current Tests

Existing file-backed and in-memory tests cover part of this contract:

- `file_store_records_once_across_instances_without_raw_jti_filename`
- `file_store_reuses_expired_entry_and_enforces_capacity`
- `file_store_fails_closed_when_directory_is_unavailable`
- `file_revocation_is_shared_across_instances`
- `revocation_policy_fails_closed_on_unavailable_backend`
- `contract_actor_replay_is_shared_across_file_backed_replicas`
- `contract_dpop_replay_is_shared_across_file_backed_replicas`

They are not a production HA claim by themselves. The production claim requires
a networked or otherwise truly shared backend, readiness gating, rollout safety,
and cross-replica replay/revocation proof in the deployment path.
