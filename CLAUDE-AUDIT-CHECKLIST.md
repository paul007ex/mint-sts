# CLAUDE-AUDIT-CHECKLIST.md — qumint-sts

**Repository:** qumint-sts (Rust OAuth 2.1 STS, RFC 8693 token exchange)  
**Last Updated:** 2026-06-13  
**Maintainer:** Paul Volosen

This checklist documents what manual code review finds that **automation tools miss**. Use this before every code review, after every change to security boundaries, and before release.

---

## Phase 1: Automated Tool Baseline (0 actual security value, but required)

| Tool | Command | Known Gaps |
|---|---|---|
| cargo-audit | `cargo audit` | Only finds known CVEs; misses logic bugs entirely |
| cargo-deny | `cargo deny check` | Dependency audit only; no code review |
| clippy | `cargo clippy --all-targets` | Does not detect integer overflow in release mode (needs `overflow-checks=true`) |
| semgrep | `semgrep --config=p/rust-security` | Pattern-based; cannot detect semantic integer overflow on custom arithmetic |
| gitleaks | `gitleaks detect` | Secrets only; not relevant to this audit |
| trivy | `trivy fs .` | Container/SBOM scanner; not applicable |

**Action:** Run all. If any fail, stop and fix. If all pass, you still have ~19 bugs waiting (historical baseline from 2026-06-12 audit).

---

## Phase 2: Manual Security Boundary Review

These are the **categories** where automation failed. Check each one in the affected files.

### A. Integer Overflow on Security Paths

**Where to look:** `crates/sts-verify/src/lib.rs:490-503` (TTL validation), `crates/sts-http/src/lib.rs:1452` (token expiry calc)

**What to check:**
- [ ] Any `a + b` on i64/u64 where both are untrusted or configurable
- [ ] Especially: `max_ttl + clock_skew_secs` (can overflow to negative, bypassing `age > cap` check)
- [ ] Especially: `iat + ttl` or `now + lifetime` (can wrap, issuing expired tokens)
- [ ] Fix: use `saturating_add()` or `checked_add().map_err()`, never silent wrap

**RFC Ref:** RFC 8693 §3, RFC 9068 (token lifetime must be enforced; overflow bypasses it)

**Test Case Template:**
```rust
#[test]
fn test_ttl_overflow_attack() {
    let max_ttl = i64::MAX / 2;
    let clock_skew = i64::MAX / 2 + 1;
    // Attack: max_ttl + clock_skew overflows to negative
    // Result: age > cap always passes (cap is negative in signed cmp)
    // Expected: saturating_add prevents this, or error is returned
}
```

---

### B. Fail-Open Defaults on Crypto/Time Paths

**Where to look:** 
- `crates/sts-http/src/bootstrap.rs` (subject JWKS bootstrap)
- `crates/sts-http/src/util.rs` and `crates/sts-verify/src/lib.rs` (`unix_now()` / `now_unix()` call paths)
- Any `.unwrap_or(default)` on clock, JWKS, or replay checks

**What to check:**
- [ ] `unix_now()` / `now_unix()` return `i64::MAX` on pre-epoch clock (fail-closed)
- [ ] JWKS fetched once at startup, never refreshed (IdP key rotation causes outage)
- [ ] File-backed replay/revocation writes call `.sync_all()` before returning success
- [ ] Any `unwrap_or(empty_list)`, `unwrap_or(0)`, `unwrap_or(true)` on trust paths
- [ ] Fix: return `Err`, don't accept with a permissive default

**RFC Ref:** RFC 8725 (fail closed on validation), RFC 5234 (key rotation support)

**Test Case Template:**
```rust
#[test]
fn test_clock_before_epoch() {
    // Mock SystemTime::now() to return pre-epoch duration
    // Expected: unix_now()/now_unix() returns fail-closed value (i64::MAX)
    // Validation must reject, not accept all tokens
}
```

---

### C. RFC Semantic Mismatches (Case-Sensitivity, Exact Path Matching)

**Where to look:** `crates/sts-dpop/src/lib.rs` (htm/htu validation), `crates/sts-http/src/lib.rs` (parameter parsing)

**What to check:**
- [ ] `htm` (HTTP method in DPoP proof) — must be **case-sensitive** (RFC 9110: `POST` not `post`)
- [ ] `htu` (target URI) — must preserve **trailing slashes** (RFC 3986: `/token/` ≠ `/token`)
- [ ] Form parameter parsing — empty strings must be treated as **omitted**, not present (OAuth 2.1 semantics)
- [ ] Client assertion parameters — if *any* of `client_id`, `client_assertion_type`, `client_assertion` is present (even empty), the request attempted that auth method; no fallback
- [ ] Fix: exact string comparison, no `.eq_ignore_ascii_case()`, no path normalization

**RFC Ref:** RFC 9449 §4.3 (htm/htu), RFC 9110 (HTTP method tokens), RFC 3986 (URI paths), OAuth 2.1 (parameter semantics), RFC 7523 (presence-based auth mode selection)

**Test Case Template:**
```rust
#[test]
fn test_htm_case_sensitivity() {
    let proof_htm = "post";  // lowercase
    let request_method = "POST";  // uppercase
    // Expected: validation FAILS (RFC 9449 requires case-sensitive match)
    assert!(validate_htm(proof_htm, request_method).is_err());
}

#[test]
fn test_htu_trailing_slash_significant() {
    let proof_htu = "https://sts.example/token/";  // trailing slash
    let request_uri = "https://sts.example/token";  // no trailing slash
    // Expected: validation FAILS (RFC 3986 treats / as significant)
    assert!(validate_htu(proof_htu, request_uri).is_err());
}
```

---

### D. Information Disclosure via Error Messages

**Where to look:** `crates/sts-http/src/lib.rs:1664-1770` (token endpoint error responses)

**What to check:**
- [ ] Error messages differ based on whether a client exists or is allowed
- [ ] Attacker can enumerate client IDs by iterating and comparing error text
- [ ] Fix: always return **the same error message** for all client-auth failures

**RFC Ref:** OAuth 2.1 §6.2.2 (error messages must not leak resource existence)

**Test Case Template:**
```rust
#[test]
fn test_client_enumeration_oracle() {
    let unknown_client = "does-not-exist";
    let known_but_unpermitted = "known-client-id";
    
    let err1 = validate_client_auth(unknown_client);
    let err2 = validate_client_auth(known_but_unpermitted);
    
    // Expected: both errors have identical message
    assert_eq!(err1.message, err2.message);
}
```

---

### E. Authorization / Ownership Checks

**Where to look:** `crates/sts-http/src/lib.rs:1343-1354` (revocation endpoint), any resource access endpoint

**What to check:**
- [ ] `/revoke` endpoint — does it verify the caller owns the token being revoked?
- [ ] Any resource/token/key endpoint — does it check `authenticated_client_id == resource_owner_id`?
- [ ] If ownership check is missing: attacker can revoke another client's token, access another client's key, etc.
- [ ] Fix: always verify ownership before granting access

**RFC Ref:** RFC 7009 (revocation endpoint must bind to caller), delegation trust model

**Test Case Template:**
```rust
#[test]
fn test_revoke_ownership_check() {
    let alice_token = issue_token("alice-client");
    let bob_client = authenticate("bob-client");
    
    // Bob tries to revoke Alice's token
    let result = revoke_token(bob_client, alice_token);
    
    // Expected: Err (Bob does not own Alice's token)
    assert!(result.is_err());
}
```

---

### F. Replay Protection Durability

**Where to look:** `crates/sts-replay/src/replay.rs`, `crates/sts-replay/src/revocation.rs`,
any persistent state mutation

**What to check:**
- [ ] After `writeln!()` to replay or revocation store, is there an explicit `fsync()` call?
- [ ] Without `fsync()`: process crash loses unfsynced writes; attacker can replay the token
- [ ] Multi-instance/multi-worker: do all instances write to the same durable store with proper locking?
- [ ] Fix: `file.sync_all()?` before returning; consider a proper ReplayStore abstraction

**RFC Ref:** RFC 7231 §4.1.2 (durable record requirements), token replay protection

**Test Case Template:**
```rust
#[test]
fn test_replay_store_durability() {
    let jti = "abc123";
    let store = FileReplayStore::new(&path)?;
    
    store.record(jti, exp)?;
    // Simulate crash (drop without flush)
    drop(store);
    
    // Restart: reload from disk
    let store2 = FileReplayStore::new(&path)?;
    
    // Expected: jti is still recorded (fsync persisted it)
    assert!(store2.is_recorded(jti));
}
```

---

### G. JWKS Refresh / Key Rotation

**Where to look:** `crates/sts-http/src/lib.rs` (bootstrap section, HttpState::new)

**What to check:**
- [ ] JWKS is fetched once at startup
- [ ] Is there a refresh mechanism? (background task, on-demand fetch, TTL-based)
- [ ] If no refresh: IdP rotates keys → STS rejects all new tokens → outage until restart
- [ ] Fix: implement `JwksCache` with configurable `refresh_interval`, background refresh task, or on-demand fetch with caching

**RFC Ref:** RFC 5234 (authorization server MUST support key rotation)

**Test Case Template:**
```rust
#[test]
async fn test_jwks_refresh_on_rotation() {
    let cache = JwksCache::new(issuer, refresh_interval);
    
    let initial_keys = cache.get_or_refresh().await?;
    assert_eq!(initial_keys.len(), 2);  // old + new key
    
    // Simulate time passing
    advance_time(refresh_interval + 1s);
    
    let refreshed_keys = cache.get_or_refresh().await?;
    // Expected: keys are re-fetched from issuer (different set or same)
    // At minimum: fetch is called again, not cached forever
}
```

---

### H. Delegation vs Impersonation (Actor Claim Semantics)

**Where to look:** `crates/sts-config/src/lib.rs` (TokenExchangeMode), `crates/sts-http/src/lib.rs` (dispatch logic)

**What to check:**
- [ ] Is TokenExchangeMode explicitly configurable (Delegation vs Impersonation vs Both)?
- [ ] When `act` claim is minted, does it preserve `sub` (delegation) or replace it (impersonation)?
- [ ] Is the dispatch based on request shape intentional (actor_token presence → delegation mode)?
- [ ] RFC 8693 requires delegation (act + sub); impersonation is a separate mode
- [ ] Docs and config must agree on which mode is active
- [ ] Fix: make the mode explicit and testable; do not silently switch modes based on request shape

**RFC Ref:** RFC 8693 §4.1 (delegation with act={sub: actor}), §4.2 (different exchange modes)

**Test Case Template:**
```rust
#[test]
fn test_delegation_preserves_subject() {
    let subject_token = issue_for_subject("user123");
    let actor_token = issue_for_actor("gateway");
    
    let exchanged = do_exchange(subject_token, actor_token, TokenExchangeMode::Delegation)?;
    
    // Expected: token has both sub and act
    assert_eq!(exchanged.sub, "user123");
    assert_eq!(exchanged.act.sub, "gateway");
}

#[test]
fn test_impersonation_replaces_subject() {
    let subject_token = issue_for_subject("user123");
    let actor_token = issue_for_actor("admin");
    
    let exchanged = do_exchange(subject_token, actor_token, TokenExchangeMode::Impersonation)?;
    
    // Expected: token has only act as subject (impersonation)
    assert_eq!(exchanged.sub, "admin");
    assert_eq!(exchanged.act, null);  // or None, depending on mode
}
```

---

## Phase 3: Code Architecture Review

**What to check:**
- [ ] No import-time side effects (no env read, no network, no file I/O at `use` time)
- [ ] `verify.rs` is not coupled to `http.rs` (domain separate from transport)
- [ ] Crypto paths do not hand-roll primitives; use maintained libraries
- [ ] Error categories are RFC-aligned (client-auth failure ≠ token-exchange failure)
- [ ] Tests import the module they exercise (not through a facade)

---

## Phase 4: RFC Conformance Stamp

Before marking a change complete, run the **Identity Platform Review** skill (if applicable):

```bash
# Pseudo-code (actual skill invocation via Claude)
invoke identity-platform-review on <file> against RFC 8693, RFC 7523, RFC 9449, RFC 8725
```

Expected output: SHIP, SHIP-WITH-CHANGES, or BLOCK (with specific findings).

---

## Phase 5: Integration Test (Live, if applicable)

**What to check:**
- [ ] Can the STS issue a delegation token to a real IdP (e.g. Okta)?
- [ ] Can a real resource server validate and accept that token?
- [ ] Can the resource server enforce scope, audience, and actor bindings?

---

## Filing a Bug

If you find a violation, file it with:

1. **Exact file/line:** `crates/sts-verify/src/lib.rs:490-503`
2. **Exact behavior:** "Integer overflow: max_ttl + clock_skew_secs wraps to negative, bypassing TTL check"
3. **RFC clause:** "RFC 8693 §3 — token lifetime must be enforced"
4. **Minimal test case:** Show how to trigger it
5. **Suggested fix:** Exact code change or approach
6. **Labels:** `claude-suspicious-bug-hunter`, severity (CRITICAL/HIGH/MEDIUM), RFC reference

Example:
```
**Title:** Integer overflow in TTL validation bypasses token lifetime enforcement

**File:** crates/sts-verify/src/lib.rs:490-503

**Bug:** 
```rust
let cap = max_ttl + clock_skew_secs;  // ← OVERFLOW VULN
let age = now - claims.iat;
if age > cap { return Err(...); }  // ← BYPASSED if cap wraps negative
```

**RFC:** RFC 8693 §3 (token lifetime must not exceed configured cap)

**Fix:** Use `saturating_add()` or `checked_add()` to prevent wrap.

**Test:**
[minimal reproducible test]
```

---

## Regression Prevention

Every closed bug gets a test. Before closing:
- [ ] Test case added to `tests/`
- [ ] Test fails without the fix
- [ ] Test passes with the fix
- [ ] Test is named clearly: `test_integer_overflow_ttl_validation()`

---

## Known Open Issues (as of 2026-06-13)

| Issue | Severity | RFC | Status |
|---|---|---|---|
| #136 | CRITICAL | RFC 8693 §3 | Integer overflow TTL validation — blocks token lifetime enforcement |
| #137 | CRITICAL | RFC 7231 §4.1 | Replay store write without fsync — enables replay on crash |
| #138 | CRITICAL | RFC 5234 | One-time JWKS fetch, no refresh — outage on IdP key rotation |
| #139 | CRITICAL | RFC 7009 | Revoke endpoint missing ownership check — cross-client token revocation |
| #140 | HIGH | OAuth 2.1 §6.2.2 | Error message enumeration oracle — client enumeration attack |
| #143 | MEDIUM | RFC 9449 §4.3 | DPoP proof iat allows future dating — replay window extended |
| #144 | MEDIUM | RFC 9449 §4.3 | DPoP htm case-sensitivity (FIXED in recent commit) |
| #127 | MEDIUM | Integration | MCP consumer rejects STS-issued tokens — quarantined test, root cause TBD |

---

## Checklist for Release / Stable Branch

Before cutting a release:
- [ ] All CRITICAL bugs fixed and closed
- [ ] All HIGH bugs fixed or explicitly deferred with documented rationale
- [ ] RFC conformance audit completed (skill: identity-platform-review)
- [ ] Integration test passes (live IdP + resource server)
- [ ] `cargo audit`, `clippy`, all automated tools pass
- [ ] All test cases from this checklist pass
- [ ] CHANGELOG updated with exact bug citations and RFC references
- [ ] Maintainer (Paul) has triple-checked the fixes

---

## How to Use This Checklist

1. **Before code review:** Read Phase 1–2. Run automated tools. Then manually audit the changed files against Phases 2–3.
2. **After finding a bug:** File it per the "Filing a Bug" section. Link it to a category above (A–H).
3. **Before release:** Complete Phase 5 and the "Release" checklist.
4. **For new contributors:** Point them to this file. "Read CLAUDE-AUDIT-CHECKLIST, run the tools, then we'll review."
5. **When a new RFC is added:** Add a new section (I, J, etc.) and update the Known Open Issues table.

---

## Contact

Maintainer: Paul Volosen  
Last Updated: 2026-06-13  
Next Review: After next major feature or security fix
