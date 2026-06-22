# Rust Product Surface

This page inventories the Python `sts-delegate` product reference material against the
current Rust implementation. It is a parity reference for issue #57, not a claim that
the Rust repo has copied every Python document.

## Current Rust Shape

| Surface | Rust status | Primary evidence | Python oracle source |
| --- | --- | --- | --- |
| Token exchange endpoint | Shipped: `POST /token` only. The legacy `/exchange` route is absent. | `crates/sts-http/src/lib.rs`; `crates/sts-http/tests/http_contract.rs`; ledger R-023/R-041 | Python `sts-delegate` API docs |
| Introspection | Shipped: authenticated `POST /introspect` for STS-issued access tokens. Inactive responses are minimal. | issues #68; ledger R-023B/R-038A | No direct Python equivalent |
| Revocation | Shipped: authenticated `POST /revoke` for STS-issued access tokens, enforced by `/introspect`. Unknown tokens return 200. | issues #88; ledger R-023C/R-038B | No direct Python equivalent |
| Authorization server metadata | Shipped: `GET /.well-known/oauth-authorization-server`, including path-aware issuer aliases and truthful token/introspection/revocation endpoint links. No authorization endpoint is shipped. | ledger R-024 through R-031A | Python `sts-delegate` API docs |
| Protected resource metadata and challenges | Moved out of `sts-http`: RFC 9728 protected-resource metadata, MCP challenges, and resource-server validation belong to QuGateway/gateway adapters. Mint Secure Token Service (STS) remains the upstream RFC 8693 token-exchange service. The supported production integration contract is `gateway_exchange`: the gateway calls Mint STS `POST /token` and forwards only the scoped STS-issued token downstream. | issues #240/#242/#290/#291; qugateway#1/#2/#3/#5; `docs/operations/agentgateway-sts-integration.md` | No direct Python equivalent |
| JWKS | Shipped: `GET /jwks` publishes public STS signing keys only. | ledger R-032/R-079 | Python `sts-delegate` claims docs |
| CLI | Shipped: `serve`, `bootstrap-check`, `smoke`, JWKS/key inspection, file-backed RSA rotation, DPoP key generation, token verification, and redacted `exchange`. | `README.md`; `crates/mint-sts-cli/src/main.rs`; ledger R-129 | Python CLI/docs are historical only |
| Delegation | Shipped: subject `sub` is preserved and actor is recorded in `act.sub`. | `crates/sts-core/src/lib.rs`; ledger R-068/R-070 | `claims.md`; `rfc8693-mapping.md` |
| Impersonation | Shipped as opt-in policy path; minted token omits `act`. | ledger R-069/R-094 through R-101 | `configuration.md`; `rfc8693-mapping.md` |
| DPoP | Shipped for token-endpoint proof validation and minted `cnf.jkt`; resource-server proof validation is out of scope. | `crates/sts-dpop`; ledger R-107 through R-120 | Python DPoP tests |
| PQC | Shipped as an explicit feature-gated ML-DSA signing path with PQC-preferred target policy, ML-DSA inbound actor-token and client-assertion verification, and no silent downgrade. The default Rust build remains a lightweight classical RS256 profile. Not FIPS validated. | README; ledger R-082/R-082A/R-130; issues #72/#73/#74/#78/#131/#135/#320 | Python PQC intent docs |
| Metrics | Shipped opt-in `/metrics`; disabled by default. | README; ledger R-044 | Python transport docs |
| Release artifacts | Shipped as source tags, hosted/local `mint-sts-cli` archives, and local Docker build. Homebrew, GHCR, `cargo-binstall`, and crates.io are not shipped in this phase. | README; `.github/workflows/release.yml`; `scripts/package_release.sh`; Dockerfile | No direct Python equivalent |

## Claims Vocabulary

| Claim or field | Rust behavior | Notes |
| --- | --- | --- |
| `iss` | Minted token issuer is the required `OBO_STS_ISSUER`. | Must match metadata `issuer`; loopback HTTP is a local-development issuer policy exception, not an implicit production default. |
| `sub` | Preserved from the validated subject token. | Delegation is not impersonation. |
| `aud` | Resolved from non-empty `audience` or `resource` and checked against target policy. | The minted token has one target audience. |
| `scope` | Downscoped against target policy and, when configured, subject scopes. | Rust emits `scope`, not `scp`, in the minted access token. |
| `act` | Present on delegation tokens; nested prior actor chains are sanitized and preserved. | `act.sub` names the actor. |
| `may_act` | Read from the subject token to authorize delegation when present. | It is not copied into the minted token as an authorization grant. |
| `client_id` | Names the authenticated caller/client for the exchange. | Distinct from RFC 8693 `act`, even when the same deployment identity is used. |
| `cnf.jkt` | Present only on DPoP-bound minted tokens. | Resource-server DPoP proof checking remains outside current Rust scope. |

## Configuration Inventory

| Python doc topic | Rust equivalent | Current status |
| --- | --- | --- |
| IdP issuer | `IDP_ISSUER` or `OKTA_ISSUER` | Required for runtime config. |
| Subject audience | `EXPECTED_SUBJECT_AUD` | Required; accepts configured audience set. |
| STS issuer | `OBO_STS_ISSUER` | Required; production should be HTTPS. Loopback HTTP is accepted only as an explicit local-development issuer. |
| Actor identities | `ACTOR_IDS` or `GATEWAY_ACTOR_ID` | Required via resolved config. |
| Actor JWKS | `ACTOR_JWKS_FILE` | Required actor trust anchor. |
| Client JWKS | `CLIENT_JWKS_FILE` | Required client trust anchor; it does not silently fall back to the actor JWKS. |
| Target policy | target policy env/file support in `sts-config` | Deny-by-default if no target permits the requested target. |
| Metrics | `STS_ENABLE_METRICS=true` | Opt-in only. |
| Signing key | `OBO_STS_KEY_FILE` | File-backed RSA is the default/classical profile. RFC 9964 AKP ML-DSA is available only when built and configured with the explicit PQC profile. KMS/HSM is tracked separately. |
| PQC signing policy | `STS_PQC_PREFERRED`, `STS_ALLOW_NON_PQC`, `STS_PQC_PREFERRED_ALGS`, target `accepted_token_signing_algs`, target `pqc_required` | Product policy only; not OAuth-standard client negotiation. |
| PQC inbound assertion policy | `STS_INBOUND_PQC_PREFERRED`, `STS_ALLOW_NON_PQC_INBOUND`, `STS_INBOUND_ASSERTION_ALGS` | Classical/default deployments allow RS256 explicitly. PQC deployments must opt into ML-DSA assertion algorithms and reject non-PQC inbound assertions unless fallback is deliberately enabled. Metadata advertises the enforced allowlist. |
| Subject-token signing policy | `STS_SUBJECT_TOKEN_SIGNING_ALGS` | IdP subject-token JWS algorithms are deployment-owned and advertised separately from client/actor assertion algorithms. |
| Replay and revocation stores | Explicit `STS_REPLAY_BACKEND` and `STS_REVOCATION_BACKEND`; supported values include memory, file, and feature-gated Redis/Valkey. File-backed shared state uses `STS_REPLAY_DIR` and `STS_REVOCATION_DIR`. | Memory is valid only for single-process/local operation. Production HA still depends on shared state, readiness, and rollout proof. |

## Error and Endpoint Mapping

| Error class | Rust surface | Notes |
| --- | --- | --- |
| `unsupported_grant_type` | JSON OAuth error from `/token` | Bad token-exchange grant. |
| `invalid_request` | JSON OAuth error from `/token` | Malformed form, unsupported token type, missing actor pair, bad subject token, or DPoP proof failure depending on gate. |
| `invalid_client` | JSON OAuth error plus caller-auth status/header behavior | Caller authentication failures, private-key JWT failures, or actor-token caller-auth failures. |
| `invalid_target` | JSON OAuth error from `/token` | Unknown target, invalid resource URI, or audience/resource mismatch. |
| `invalid_scope` | JSON OAuth error from `/token` | No scope remains after downscoping. |
| `server_error` | Sanitized JSON OAuth error | Signing/internal failures should not leak private detail. |
| HTTP 503 | Deployment/runtime exhaustion path | Replay-store exhaustion is fail-closed. |
| `active:false` | Minimal JSON from `/introspect` | Expired, revoked, malformed, wrong issuer, bad signature, unknown `kid`, or unsupported tokens. |
| Revocation 200 | Empty/safe success response from `/revoke` | Valid, already revoked, malformed, and unknown tokens all avoid token-existence disclosure. |

## Docs Port Plan

| Python source | Rust doc action |
| --- | --- |
| `reference/claims.md` | Convert into a Rust claims/reference page after issue #57, using the table above as the source map. |
| `reference/configuration.md` | Convert into a Rust env/config page tied to `sts-config` tests and README commands. |
| `reference/errors.md` | Convert into a Rust endpoint error page tied to `sts-http` contract tests. |
| `reference/api.md` | Convert into Rust crate/API and HTTP API references; keep full Authorization Server routes as non-goals. |
| `reference/glossary.md` | Convert into a Rust glossary using protocol terms, not Python module names. |
| `how-to/run-as-a-service.md` | Convert into Rust `mint-sts-cli serve` operations guidance and link to the production runbook. |
| `how-to/configure-your-idp.md` | Convert into Rust config guidance. Live Okta proof must stay separate from offline fixtures. |
| `how-to/configure-target-policy.md` | Convert into target policy examples backed by `sts-config` behavior. |
| `how-to/verify-a-scoped-token.md` | Convert into Rust `/jwks` and CLI verification guidance with redacted tokens. |

## Non-Goals

- Do not document Rust as a full OAuth Authorization Server. It does not ship `/authorize`,
  dynamic registration, refresh-token issuance, login, consent, ID tokens, UserInfo, or browser
  sessions.
- Do not imply `/revoke` provides refresh-token family revocation. Current revocation is scoped to
  STS-issued access tokens and is observable through `/introspect`.
- Do not claim KMS/HSM key custody until concrete provider work lands.
- Do not claim JWE, ML-KEM, encrypt/decrypt endpoints, or PQC VPN readiness from
  ML-DSA sign/JWKS/verify alone.
- Do not claim PQC is the default profile. Classical RS256 is the default
  lightweight profile; PQC is explicit.
- Do not claim production multi-replica replay/revocation safety without shared state,
  durability validation, and deployment guardrails.
- Do not claim a hosted live-tenant run unless the run used configured real tenant values and
  redacted all bearer tokens and private material.
