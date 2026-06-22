# ADR-0023: Detailed module-decomposition plan (codex-reviewable)

**Status:** Proposed — DISCUSSION/REVIEW. No code moved by this ADR.
**Date:** 2026-06-15
**Deciders:** Paul Volosen (pending), codex review requested
**Supersedes the structural detail of:** ADR-0021 (which stated the *intent*; this
states the *exact moves*). The current gate-safety invariant is tracked in
`AGENTS.md` and enforced by the shared exchange gate funnel described here.

**Revised after codex review (2026-06-15):** codex correctly observed that "split
large files" is insufficient — the plan must define **crate ownership** (which
logic belongs in `sts-core` / `sts-jose` / `sts-http` / cli), require a
**no-behavior-change first pass**, give **compile/test acceptance gates per
step**, and **sequence anything touching `/token`, JWKS, replay, or `may_act`
AFTER** the low-risk extraction. §0.5 below is the answer; §2–§4 are the
mechanics under it.

---

## 0.5 Crate ownership (codex's first demand) — answered with evidence

### Finding: `sts-http` is *declared* transport-only but *holds* domain logic
`scripts/check_architecture_boundaries.py` already encodes the intended rule:
`TRANSPORT_ONLY_NORMAL_DEPS = {axum, http, http-body-util, tower}` — i.e.
`sts-http` is meant to be HTTP plumbing over the domain crates
(`sts-core`/`sts-jose`/`sts-verify`/`sts-replay`/`sts-dpop`). In reality it
contains the exchange domain logic. Measured (each fn's body, 2026-06-15):

| Function (in sts-http today) | axum/http transport refs in body | True owner |
|---|:--:|---|
| `gate_may_act` | 0 | **domain** (exchange) |
| `exchange_delegation` | 0 | **domain** (exchange) |
| `exchange_impersonation` | 0 | **domain** (exchange) |
| `validate_request_params` | 0 | **domain** (exchange) |
| `resolve_scope_for_request` | 0 | **domain** (exchange) |
| `signing_decision_for_target` | 0 | **domain** (exchange) |
| `verify_actor_token` | 0 | **domain** (delegates to sts-verify) |
| `validate_actor_identity` | 0 | **domain** (exchange) |
| `effective_exchange_mode` | 0 | **domain** (exchange) |

All nine are **pure logic with zero transport dependency**; they are coupled to
the transport layer only through their return type `HttpError`, which wraps
`http::StatusCode` + `www_authenticate` (an HTTP concern). That coupling is the
*only* thing keeping them in `sts-http`.

### Decision: introduce a transport-neutral error + a domain home for exchange
1. **`ExchangeError` (transport-neutral)** lands in `sts-core`: an enum of OAuth
   error *kinds* (`InvalidRequest`, `InvalidClient`, `InvalidTarget`,
   `InvalidGrant`, `ServerError`, …) + a description, **no `StatusCode`**. The
   existing `HttpError` stays in `sts-http` and gains
   `impl From<ExchangeError> for HttpError` (the kind→status+www-authenticate
   mapping is the transport boundary — exactly where it belongs).
2. **Exchange orchestration + gates** move to a domain crate. Two options for
   review:
   - **(A) new `sts-exchange` crate** depending on core/jose/verify/replay/dpop —
     cleanest single-responsibility home; updates `ALLOWED_NORMAL_WORKSPACE_DEPS`.
   - **(B) fold into `sts-core`** — fewer crates, but `sts-core` then depends on
     verify/replay/dpop, widening its currently-empty dep set (`sts-core: set()`).
   **Recommendation: (A) `sts-exchange`.** It keeps `sts-core` a leaf and gives
   `gate_may_act` + `apply_common_gates` a precise, testable home,
   independent of HTTP. `sts-http` then re-exports nothing of these; it *calls*
   them.

### Resulting crate ownership map (target)
| Crate | Owns | Depends on |
|---|---|---|
| `sts-core` | shared types, `ExchangeError`, claim structs | (none — stays leaf) |
| `sts-jose` | compact JWS, RSA/ML-DSA signing, JWKS | sts-core |
| `sts-verify` | subject/actor token verification | sts-jose |
| `sts-replay` | replay + revocation stores | (none) |
| `sts-dpop` | DPoP proof validation | (none) |
| `sts-config` | env→RuntimeConfig parsing | (none) |
| **`sts-exchange` (new)** | exchange orchestration, all authz **gates**, scope/target/signing-decision logic | core, jose, verify, replay, dpop, config |
| `sts-http` | **transport only**: routing, form parse, HttpError mapping, handlers calling sts-exchange | axum/http + sts-exchange + sts-config |
| `qumint-sts-cli` | CLI dispatch | sts-http, sts-jose, sts-dpop |

This is the architecturally-correct target. **It is also higher-risk** (touches
`/token`, JWKS, replay, may_act) — so per codex it is sequenced LAST (Phase 4),
after the behavior-preserving file moves prove the test harness holds.

### Revised phase order (codex's risk-sequencing demand)
- **Phase 1** (lowest risk): extract inline tests, all 8 crates. No prod code. §2.
- **Phase 2** (low risk): split `sts-http` *within the crate* by responsibility —
  files only, no crate moves, no logic change. §3. This makes the domain-vs-
  transport seam visible as files first.
- **Phase 3** (low risk): same intra-crate split for cli/jose/config. §4.
- **Phase 4** (HIGH risk — `/token`, JWKS, replay, may_act): the crate-ownership
  move — introduce `ExchangeError` in sts-core, create `sts-exchange`, relocate
  the 9 domain fns + gates, add `From<ExchangeError> for HttpError`. Each fn
  moved one at a time with a failing-first contract test confirming identical
  HTTP behavior. Gated behind Phases 1–3.

### Per-step acceptance gates (codex's "compile/test criteria" demand)
Every PR in every phase must, before merge:
1. `cargo build --workspace` clean.
2. `cargo test --workspace` = **258 passing** (the invariant count; Phase-4 PRs
   that add gate-coverage tests state the new count explicitly and why).
3. `cargo fmt --check` + `cargo clippy --workspace --all-targets -- -D warnings` clean.
4. `python3 scripts/check_architecture_boundaries.py` = pass (Phase-4 PRs update
   the ALLOWED map in the SAME PR that introduces `sts-exchange`, so the gate
   stays green).
5. `qumint-sts-cli` smoke build (the 3 public consumers) succeeds.
6. For Phase-2/3 (pure moves): the diff is verifiably cut/paste — **no logic
   change**. For Phase-4 (crate move): each fn relocation carries a failing-first
   test proving HTTP behavior is byte-identical pre/post.

---

## 0. Honest ROI statement (read first)

This decomposition **does not delete code**. Full audit 2026-06-15 (all 8
crates, every one single-file today):

| File | Lines | Inline tests | After split, biggest resulting file |
|---|---:|---:|---:|
| `crates/sts-http/src/lib.rs` | 3652 | 1238 | ~600 (handlers+exchange spread across ~12 files) |
| `crates/qumint-sts-cli/src/main.rs` | 3233 | 1259 | ~400 (per-subcommand files) |
| `crates/sts-jose/src/lib.rs` | 2450 | 666 | ~700 |
| `crates/sts-config/src/lib.rs` | 1385 | 304 | ~700 |
| `crates/sts-verify/src/lib.rs` | 993 | 401 | ~592 (Phase-1 only; prod-split deferred) |
| `crates/sts-dpop/src/lib.rs` | 931 | 408 | ~523 (Phase-1 only) |
| `crates/sts-replay/src/lib.rs` | 699 | 178 | ~521 (Phase-1 only) |
| `crates/sts-core/src/lib.rs` | 495 | 164 | ~331 (Phase-1 only) |
| **Total inline tests to relocate** | | **4,618** | |

**Net line delta ≈ +90** (module declarations, `pub use` re-exports across 8
crates). The
justification is **bug-prevention and reviewability**, not size. The only
genuine code *saving* comes from shared conformance tooling, and only at the 2nd
consuming repo. If the decision metric is "lines saved," this ADR does not pass;
if it is "make the #228 class of bug structurally hard," it does.

## 1. Invariants the whole plan MUST preserve

1. **Public API unchanged.** `crates/sts-http/src/lib.rs` today exposes exactly
   13 `pub` items (enumerated in §3.1). After the split, `lib.rs` becomes a thin
   root that `pub use`-re-exports all 13 from their new modules. **No caller
   edits.**
2. **Only 3 external consumers exist** (verified via `rg 'sts_http::'`):
   `sts_http::serve_from_env`, `sts_http::bootstrap_check_from_env`,
   `sts_http::BootstrapError` — all from `qumint-sts-cli`. These three are the
   regression tripwire; a smoke build of the CLI proves the API held.
3. **No logic changes inside a move commit.** Renames/moves only. `cargo test
   --workspace` must produce the identical pass count (currently **258**) after
   each commit. Any behavior change is a separate PR with a failing-first test.
4. **Each phase is its own PR**, small enough to review by eye.
5. A `.git-blame-ignore-revs` entry is added for each pure-move commit so
   `git blame` ignores the relocation.

## 2. Phase 1 — extract inline tests (mechanical, behavior-preserving)

For each file, replace the trailing `#[cfg(test)] mod tests { … }` with
`#[cfg(test)] mod tests;` and move the body verbatim to a sibling file.

**Full audit 2026-06-15 — Phase 1 applies to ALL 8 crates** (every crate carries
inline tests; an earlier draft undercounted the smaller crates):

| Source file | Total L | `#[cfg(test)]` at L | New file | Lines moved |
|---|---:|---:|---|---:|
| `sts-http/src/lib.rs` | 3652 | 2414 | `sts-http/src/tests.rs` | 1238 |
| `qumint-sts-cli/src/main.rs` | 3233 | 1974 | `qumint-sts-cli/src/tests.rs` | 1259 |
| `sts-jose/src/lib.rs` | 2450 | 1784 | `sts-jose/src/tests.rs` | 666 |
| `sts-dpop/src/lib.rs` | 931 | 523 | `sts-dpop/src/tests.rs` | 408 |
| `sts-verify/src/lib.rs` | 993 | 592 | `sts-verify/src/tests.rs` | 401 |
| `sts-config/src/lib.rs` | 1385 | 1081 | `sts-config/src/tests.rs` | 304 |
| `sts-replay/src/lib.rs` | 699 | 521 | `sts-replay/src/tests.rs` | 178 |
| `sts-core/src/lib.rs` | 495 | 331 | `sts-core/src/tests.rs` | 164 |
| **Total** | | | | **~4,618 lines relocated** |

(`#[cfg(test)]` lines are approximate start markers; the exact `sed` start is the
line of the trailing `#[cfg(test)]` attribute in each file.)

**Per-file procedure (exact):**
1. `sed -n '<start>,$p' src/lib.rs > src/tests.rs` then in `tests.rs` delete the
   outer `#[cfg(test)] mod tests {` wrapper line and its closing brace, so the
   file is the module *body* (functions become top-level items of `mod tests`).
2. In `lib.rs`, delete from `<start>` to EOF, append `#[cfg(test)]\nmod tests;`.
3. Add `use super::*;` at the top of `tests.rs` (the inline block relied on it
   implicitly).
4. `cargo test -p <crate>` → identical pass count.
5. Commit; add the commit SHA to `.git-blame-ignore-revs`.

**Acceptance:** workspace test count stays 258; `cargo fmt --check`,
`clippy -D warnings`, `check_architecture_boundaries.py` all green.

**Phase-1 PRs:** 8 (one per crate). Risk: near-zero (no prod code touched). Can
land in any order; smaller crates (sts-core, sts-replay) first to shake out the
`use super::*;` pattern before the 1200-line moves.

## 3. Phase 2 — decompose `sts-http` prod code by responsibility

### 3.1 The 13 public items to preserve (re-exported from `lib.rs`)
`HttpState` (L90), `router` (L345), `BootstrapError` (L392),
`build_state_from_env` (L445), `build_state_from_source` (L450),
`build_state_from_config` (L456), `serve_from_env` (L533),
`bootstrap_check_from_env` (L576), `bootstrap_check_from_source` (L582),
`AuthorizationServerMetadata` (L912), `ProtectedResourceMetadata` (L934),
`TokenResponse` (L946), `HttpError` (L1010).

### 3.2 Target layout + exact function assignment (every fn from current lib.rs)

```
crates/sts-http/src/
├── lib.rs        # module wiring + `pub use` of the 13 items above. ~40 lines.
├── state.rs      # HttpState L90-232, RevocationState L233-262, revocation_key L254,
│                 #   MetricsState L263-335, escape_prometheus_label L336,
│                 #   build_state_from_{env,source,config} L445-489
├── bootstrap.rs  # BootstrapError L392-443, build_replay_policy L490,
│                 #   build_revocation_policy L501, validate_inbound_assertion_algorithms L510,
│                 #   validate_pqc_inbound_assertion_backend L520/525,
│                 #   serve_from_env L533, shutdown_signal L549,
│                 #   bootstrap_check_from_{env,source} L576-587,
│                 #   parse_bind_addr L588, is_loopback_ip L603,
│                 #   load_signer L610, load_file_signer L621,
│                 #   load_mock_external_signer L642, verify_external_signer_at_bootstrap L693,
│                 #   load_pqc_signer L710/727, published_jwks L739,
│                 #   load_subject_jwks L756, load_public_jwks_file L765,
│                 #   normalize_public_jwks_value L800, read_checked_file L871,
│                 #   check_file_mode L881
├── router.rs     # router L345-391
├── error.rs      # HttpError L1010-1096, IntoResponse impl L1097-1124,
│                 #   map_core_error L2303, map_subject_verify_error L2312,
│                 #   map_replay_error L2328, map_client_assertion_replay_error L2337,
│                 #   map_dpop_error L2347, map_dpop_replay_error L2351
├── metadata.rs   # AuthorizationServerMetadata L912, ProtectedResourceMetadata L934,
│                 #   livez L1128, readyz L1135, jwks L1147, openapi L1151,
│                 #   metrics L1169, metadata L1178,
│                 #   protected_resource_challenge L1208, protected_resource_metadata L1231,
│                 #   method_not_allowed L1248, token_method_not_allowed L1259
├── forms.rs      # TokenForm L964, OnlineTokenForm L981, TokenForm impl L989,
│                 #   TokenResponse L946, parse_token_form L1265,
│                 #   is_recognized_token_form_key L1290, parse_online_token_form L1308,
│                 #   is_online_token_param L1325, require_form_urlencoded L1332,
│                 #   reject_authorization_header_client_auth L1344,
│                 #   assign_token_form_value L1357, assign_online_token_form_value L1382,
│                 #   non_empty_form_value L1393, required_online_token L1397
├── handlers/
│   ├── mod.rs    # re-export
│   ├── token.rs       # token L1456, token_inner L1467
│   ├── introspect.rs  # introspect L1409, introspection_response_for_token L1800,
│   │              #   verified_sts_access_token L1825
│   └── revoke.rs      # revoke L1424
├── exchange/
│   ├── mod.rs    # EffectiveExchangeMode L67, VerifiedExchange L72,
│   │             #   SigningDecision L82, effective_exchange_mode L1865,
│   │             #   validate_request_params L1993, validate_client_assertion_type L2064,
│   │             #   is_supported_input_token_type L2073,
│   │             #   is_supported_requested_token_type L2077,
│   │             #   resolve_target_for_request L2145, signing_decision_for_target L2166,
│   │             #   resolve_scope_for_request L2217, subject_scope_string L2251
│   ├── delegation.rs    # exchange_delegation L1526, delegation_client_id L1522
│   ├── impersonation.rs # exchange_impersonation L1611
│   └── gates.rs   # ALL authz gates: gate_may_act L2121, validate_actor_identity L2105,
│                 #   verify_actor_token L2081, + new apply_common_gates()
├── client_auth.rs# authenticate_online_client L1737, authenticate_client_if_present L1887,
│                 #   key_binding_registry L1966, record_client_assertion_replay L1972,
│                 #   client_assertion_jti L1984
├── dpop_glue.rs  # validate_dpop_header L1696, record_dpop_replay L1722,
│                 #   token_type_for_sender L1733
└── util.rs       # act_claim_from_value L2274, act_claim_from_value_at_depth L2278,
                  #   join_scopes L2360, public_cache_headers L2364, token_headers L2375,
                  #   security_headers L2382, new_jti L2388, hex_lower L2394, unix_now L2404
```

Resulting file sizes (estimated): no file > ~650 lines; `gates.rs` ~120;
`exchange/` total ~450 spread over 4 files.

### 3.2.1 Completeness audit (all 175 functions accounted for)

`rg '\bfn ' crates/sts-http/src/lib.rs` = **175** total; `rg '^(pub )?(async )?fn '`
= **93** free functions (the ones named individually in §3.2). The remaining
**82 are methods inside 14 `impl` blocks** and move *with their type*, not
independently. Explicit placement of every `impl` block:

| `impl` block (line) | Methods | Moves to | (with type) |
|---|---:|---|---|
| `HttpState` L102 | 8 (token_endpoint, jwks_uri, introspection_endpoint, revocation_endpoint, issuer_path, issuer_origin, resource_identifier_for_metadata_path, resource_metadata_url_for_resource_path) | `state.rs` | HttpState |
| `RevocationState` L237 | 2 (new, revoke) | `state.rs` | RevocationState |
| `MetricsState` L270 | (constructors/record) | `state.rs` | MetricsState |
| `TokenForm` L989 | (accessors) | `forms.rs` | TokenForm |
| `HttpError` L1018 | constructors (invalid_request, invalid_client, invalid_target, server_error, …) | `error.rs` | HttpError |
| `Display for BootstrapError` L402, `Error` L416, `From<{Config,Jose,Verify,Replay}Error>` L418/424/430/436 | trait impls | `bootstrap.rs` | BootstrapError |
| `Display for HttpError` L1085, `Error` L1095, `IntoResponse for HttpError` L1097 | trait impls | `error.rs` | HttpError |

So the move unit is **"struct + its `impl` blocks together"**; no method is
orphaned and the 93+82=175 count is fully reconciled. This applies identically
to the Phase-3 crates (their method-bearing types move whole).

### 3.2.2 Scope of this audit
Verified 2026-06-15: **every crate's production code is a single `.rs` file**
(`lib.rs`, or `main.rs` for the CLI) — there are no pre-existing submodules,
`include!`, or `build.rs`-generated sources to reconcile. The file list in §0 is
therefore the complete production-code surface. (Test files under `tests/` —
`http_contract.rs` 2920, `fuzz_tests.rs` 802, `k8s_manifest_lint.rs` — are out of
scope for the decomposition; they are already separate and legitimately large.)

### 3.3 The security payoff (why a single gates module matters)
Today `exchange_delegation` (L1526) and `exchange_impersonation` (L1611) each
hand-pick which gates to call. #228 happened because impersonation omitted
`gate_may_act`. After consolidation, one `gates` module exposes
`apply_common_gates(ctx)`; both `delegation` and `impersonation` call it. A gate
added there is enforced on both paths; a reviewer checks one file to answer "what
gates exist."

**Two homes, two phases (do not conflate):**
- **Phase 2 (this section, low-risk file move):** gates land in
  `sts-http/src/exchange/gates.rs`, still returning `HttpError`, still in the
  transport crate. This is intra-crate reshuffling only — it makes the gate set
  visible as one file without changing crate boundaries or behavior.
- **Phase 4 (§0.5, HIGH-risk crate move, issue #237):** the gates module relocates
  to the new `sts-exchange` crate and switches its return type to the
  transport-neutral `ExchangeError`; `sts-http` maps `ExchangeError → HttpError`
  at its boundary. This is the architecturally-correct end state codex asked for,
  sequenced LAST.
`apply_common_gates` exists in both phases — only its *crate* and *error type*
change between them. `gate_may_act` stays enforced on both paths throughout.

### 3.4 Phase-2 PR sequencing (each green independently)
1. `util.rs` + `error.rs` (leaf helpers, no deps on the rest) — smallest, proves the pattern.
2. `state.rs`, `bootstrap.rs` (the `pub` API items; CLI smoke build is the gate).
3. `metadata.rs`, `forms.rs`, `router.rs`.
4. `client_auth.rs`, `dpop_glue.rs`.
5. `exchange/` (mod + delegation + impersonation + gates) — the security-relevant one, reviewed most carefully.
6. `handlers/` (token, introspect, revoke).

After each: `cargo test --workspace` = 258, clippy clean, CLI builds.

## 4. Phase 3 — remaining large modules (sketch, detail deferred to own ADRs)

- **`qumint-sts-cli/src/main.rs`** → `main.rs` (clap `Command` L37 + dispatch only)
  + `commands/{jwks,key,pqc,dpop,token,exchange,serve,smoke,bootstrap_check}.rs`.
  The 11 arg structs (L79-287) move next to their command. `run_pqc_preflight`
  L398 → `commands/pqc.rs`. This is the largest Phase-3 item; gets its own ADR
  with the same fn-level table as §3.2.
- **`sts-jose/src/lib.rs`** → `rsa.rs`, `mldsa.rs`, `jws.rs`, `jwks.rs`, `lib.rs`
  (trait + re-export). Split by primitive.
- **`sts-config/src/lib.rs`** → `lib.rs` + `parse/{signing,inbound,replay,revocation,dpop}.rs`.
- `sts-verify` (993), `sts-dpop` (931), `sts-replay` (699): **defer**; revisit
  only past ~1200 lines.

## 5. Risks & mitigations

| Risk | Mitigation |
|---|---|
| Public API accidentally changed | §1.1 enumerates all 13; CLI smoke build + `cargo public-api` diff in CI for the phase |
| `git blame` noise | `.git-blame-ignore-revs` per move commit |
| Merge conflicts with in-flight work | Land Phase 1 first (test-only); freeze sts-http feature PRs during Phase 2 |
| Hidden `pub(crate)` coupling surfacing | Compiler catches it; fix is adding `pub(crate) use` in `lib.rs`, no logic change |
| Reviewer can't verify "no logic change" | Each move PR diff is verifiable as cut/paste; CI test count is the invariant |

## 6. Decision requested from review

1. Approve the §0.5 **crate-ownership** target (new `sts-exchange` crate +
   transport-neutral `ExchangeError` in `sts-core`), or pick option (B)
   fold-into-`sts-core`, or propose another home.
2. Approve the §3.2 function→module mapping for the Phase-2 intra-`sts-http`
   split, or propose regroupings.
3. Approve the revised phase ordering (1 tests → 2 sts-http files → 3 cli/jose/
   config files → 4 crate move) and the "one PR per module" granularity, with
   `/token`/JWKS/replay/`may_act` confined to Phase 4 (#237).
4. Confirm `apply_common_gates()` + the gate consolidation lands as its **own**
   failing-first security PR (separate from any pure move), in its Phase-2 interim
   home (`sts-http/src/exchange/gates.rs`, `HttpError`) and again at its Phase-4
   final home (`sts-exchange`, `ExchangeError`) — recommended.
5. Confirm the ROI framing in §0 is acceptable (this is reviewability/safety
   spend, not code reduction).
## Review Note

The split needs explicit crate ownership, migration order, and acceptance gates. "Split large files" is not enough. Define which logic stays in `sts-core`, `sts-jose`, `sts-http`, and `qumint-sts-cli`; require a no-behavior-change first pass; and state the compile/test criteria for each step. Any plan touching `/token`, JWKS, replay, or `may_act` should be sequenced after the low-risk test/module extraction work.

This plan should also be decomposed into multiple ADRs if the harness extraction and crate boundary extraction are not the same change. The lower-risk first step is to move live-proof / test-harness logic out of production crates, keep runtime behavior unchanged, and prove that with tests before committing to any crate split. If the module extraction remains clean, follow with a separate ADR for crate-boundary changes.

Concrete sequencing:
1. Extract tests and live-proof harnesses out of production code.
2. Keep `sts-http`, `sts-core`, `sts-jose`, and `qumint-sts-cli` behavior unchanged.
3. Prove the refactor with compile, unit, contract, and live proof checks.
4. Only then decide whether any crate split is warranted.
