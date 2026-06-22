# Product Surface

This page inventories the current Mint Secure Token Service (STS) surface. It is
an implementation reference for engineers and reviewers. Roadmap and packaging
status are called out only where they affect current integration choices.

## Current Shape

| Surface | Rust status | Primary evidence | Notes |
| --- | --- | --- | --- |
| Token exchange endpoint | Shipped: `POST /token` only. The legacy `/exchange` route is absent. | `crates/sts-http/src/lib.rs`; `crates/sts-http/tests/http_contract.rs` | RFC 8693 surface. |
| Introspection | Shipped: authenticated `POST /introspect` for STS-issued access tokens. Inactive responses are minimal. | `crates/sts-http/tests/http_contract.rs` | RFC 7662-style online validation. |
| Revocation | Shipped: authenticated `POST /revoke` for STS-issued access tokens, enforced by `/introspect`. Unknown tokens return 200. | `crates/sts-http/tests/http_contract.rs` | RFC 7009-style revocation. |
| Authorization server metadata | Shipped: `GET /.well-known/oauth-authorization-server`, including path-aware issuer aliases and truthful token/introspection/revocation endpoint links. No authorization endpoint is shipped. | `crates/sts-http/tests/http_contract.rs` | RFC 8414 metadata. |
| Protected resource metadata and challenges | Gateway/resource-server layer owns RFC 9728 protected-resource metadata, MCP challenges, and resource-server validation. The supported integration contract is gateway-driven token exchange: the gateway calls Mint STS `POST /token` and forwards only the scoped STS-issued token downstream. | `docs/operations/agentgateway-sts-integration.md`; HTTP contract tests assert no `/gateway_exchange` route. | Keep `sts-http` thin. |
| JWKS | Shipped: `GET /jwks` publishes public STS signing keys only. | `crates/sts-http/tests/http_contract.rs` | Private key members must not appear. |
| CLI | Shipped: `serve`, `bootstrap-check`, `smoke`, JWKS/key inspection, file-backed RSA rotation, DPoP key generation, token verification, and redacted `exchange`. | `README.md`; `crates/mint-sts-cli/src/main.rs`; ledger R-129 | Operator and developer entry point. |
| Delegation | Shipped: subject `sub` is preserved and actor is recorded in `act.sub`. | `crates/sts-core/src/lib.rs`; `crates/sts-http/tests/http_contract.rs` | RFC 8693 actor claim semantics. |
| Impersonation | Shipped as opt-in policy path; minted token omits `act`. | `crates/sts-http/tests/http_contract.rs` | Policy-controlled path. |
| DPoP | Shipped for token-endpoint proof validation, minted `cnf.jkt`, and target-policy `require_dpop`; resource servers own proof validation on resource requests. | `crates/sts-dpop`; `crates/sts-http/tests/http_contract.rs` | RFC 9449 sender constraint. |
| Metrics | Shipped opt-in `/metrics`; disabled by default. | README; HTTP contract tests | Operational surface only. |
| Release artifacts | Source tags and local `mint-sts-cli` archives are current. Hosted archives are produced after the release workflow succeeds and Actions publishing capacity is available. Local Docker build is supported; Homebrew, GHCR, `cargo-binstall`, crates.io, PyPI, and Windows installers are separate distribution lanes. | README; `.github/workflows/release.yml`; `scripts/package_release.sh`; Dockerfile | Distribution claim boundary. |
| Python package | Local thin client SDK with import name `mint_sts` that calls the running Rust STS service over RFC 8693 HTTP; packaging is PyPI-forward. | README; `python/README.md` | PyPI-forward package lane; Rust remains the STS service and security boundary. |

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
| `cnf.jkt` | Present only on DPoP-bound minted tokens. | `require_dpop=true` makes DPoP binding mandatory for that target; resource-server DPoP proof checking remains outside current Rust scope. |

## Configuration Inventory

| Configuration area | Environment/config surface | Current status |
| --- | --- | --- |
| IdP issuer | `IDP_ISSUER` or `OKTA_ISSUER` | Required for runtime config. |
| Subject audience | `EXPECTED_SUBJECT_AUD` | Required; accepts configured audience set. |
| STS issuer | `OBO_STS_ISSUER` | Required; production should be HTTPS. Loopback HTTP is accepted only as an explicit local-development issuer. |
| Actor identities | `ACTOR_IDS` or `GATEWAY_ACTOR_ID` | Required via resolved config. |
| Actor JWKS | `ACTOR_JWKS_FILE` | Required actor trust anchor. |
| Client JWKS | `CLIENT_JWKS_FILE` | Required client trust anchor; it does not silently fall back to the actor JWKS. |
| Target policy | target policy env/file support in `sts-config` | Deny-by-default if no target permits the requested target; `require_dpop=true` requires sender-constrained issuance for that target. |
| Metrics | `STS_ENABLE_METRICS=true` | Opt-in only. |
| Signing key | `OBO_STS_KEY_FILE` | File-backed RSA signing is the documented default. KMS/HSM is tracked separately. |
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


## Boundary Contract

| Area | Owning surface |
| --- | --- |
| OAuth login, consent, browser sessions, refresh tokens, ID tokens, UserInfo, and dynamic registration | Authorization server or identity provider, not Mint STS. |
| STS-issued access-token revocation | Mint STS `/revoke`, observable through Mint STS `/introspect`. |
| Refresh-token family revocation | Identity provider or authorization server. |
| KMS/HSM key custody | Future signing provider work; the current shipped runtime uses the file signing provider. |
| JWE and encrypt/decrypt APIs | Future cryptographic service work, not the current STS token-exchange surface. |
| Multi-replica replay/revocation safety | Mint STS with configured shared state and deployment proof. Memory-backed state is a single-process/local mode. |
| Hosted live-tenant evidence | Release evidence that uses configured real tenant values and redacts bearer tokens, assertions, private keys, Authorization headers, raw JWTs, and raw replay identifiers. |
