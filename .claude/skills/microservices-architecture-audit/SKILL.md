---
name: microservices-architecture-audit
description: Read-only service-design audit of QuMint (the Rust RFC 8693 STS) against microservices / cloud-native principles — statelessness & horizontal scaling, 12-factor, observability, resilience/failure-modes, API/contract surface, and crate coupling. This is SERVICE DESIGN, distinct from k8s-config security (that's the infra review). Audit only: produce findings + a 12-factor scorecard + a fleet-readiness verdict; file GitHub issues for anything new; never fix code.
---

# Microservices Architecture Audit

**Audit only. Verify by reading code (cite file:line). File a GitHub issue for every new
finding (search existing issues first to avoid dups). Never modify code.**

This audits whether QuMint behaves as a correct, scalable microservice — NOT whether the
Kubernetes YAML is hardened (that is the separate infra/terraform review). The two
overlap on statelessness (#146) but ask different questions: here the question is
"does the *service* run correctly as a fleet," not "is the *manifest* secure."

## Setup

```bash
export OPENSSL_DIR=/opt/homebrew/opt/openssl@3.6   # 3.5+ required for ML-DSA
cd /Users/Shared/claude/qumint
cargo build --workspace          # confirm it compiles before auditing
```

## Source map (where each concern lives)

- Service entrypoint / bind / shutdown: `crates/sts-cli/src/main.rs`, `crates/sts-http/src/lib.rs` (`serve_from_env`, `router`)
- In-process state: `crates/sts-replay/src/lib.rs` (replay), `crates/sts-http/src/lib.rs` (`RevocationState`, `MetricsState`)
- Config (12-factor III): `crates/sts-config/src/lib.rs`
- Backing service (IdP JWKS): `crates/sts-verify/src/lib.rs` (`resolve_idp_jwks`, `fetch_jwks`)
- Crate layering: `Cargo.toml` workspace + each crate's deps

## The six dimensions — what to check, with the known traps

### 1. Statelessness & horizontal scaling (the load-bearing one)
- Find every piece of in-process mutable state. For each, ask: **does correctness break with >1 replica?**
- Replay store: is the default in-memory? Is there a shared/file backend, and is it actually *wired* (not just defined)? A `jti` accepted on pod A must be rejected on pod B.
- Revocation: is there a shared backend AND a config knob, or is it unconditionally in-memory? (Trap: replay may have a `FileReplayStore` opt-in while revocation has *nothing* — revocation then fails open across a fleet with no operator fix short of code change.)
- Verdict per state object: stateless / single-replica-only / fixable-via-config.
- Cross-ref #146 (shared-replay), #44.

### 2. 12-factor (score each I–XII)
III config-in-env · VI processes share-nothing/stateless · VIII concurrency (scale by process) ·
IX disposability (TWO halves — score honestly: fast start AND **graceful shutdown on SIGTERM** — grep `with_graceful_shutdown`, `ctrl_c`, `signal`; a service can pass the start half and fail the shutdown half, which a single PASS/FAIL bit obscures — note both) ·
XI logs as event streams · IV backing services attached/swappable. Trap: a service can pass III/V/VII
and still FAIL VI/VIII/IX/XI — score honestly.

### 3. Observability
- `/metrics`: real Prometheus counters/histograms or a stub? Read `MetricsState`.
- Structured logging / tracing / request-IDs? (grep `tracing::`, `tracing_subscriber` outside tests.) No tracing = blind in prod.
- Audit trail: is `STS_AUDIT_HASH_CHAIN` parsed-but-unused? (Trap #145 — dead flag implying a control that doesn't exist.)
- Health model: distinct liveness vs readiness? Does readiness gate on JWKS-loaded / replay-backend-reachable, or is it always-200 theater? **Checklist item:** does the router even expose `/livez` + `/readyz`? (QuMint historically had NONE — not even always-200 ones; `bootstrap_check` was a CLI one-shot, not an endpoint.)

### 4. Resilience & failure modes
- IdP JWKS: fetched once at boot and never refreshed (#138)? → outage on IdP key rotation until restart. Retry/backoff/circuit-breaker on the IdP call?
- Request timeout / concurrency limit / body-size limit on the router (#182)? `tower` present but unused = slow-loris exposure.
- Fail-closed on dependency failure (store full → 503, IdP unreachable → deny)?

### 5. API / contract surface
- Enumerate endpoints. Single bounded context (token exchange) or scope creep? Versioning strategy? Backward-compat posture?

### 6. Coupling & bounded context
- Crate dependency direction clean (transport → app → domain, no cycles)? Does transport own policy it shouldn't (#183 PQC policy in `sts-http`)?

## Deliverable

1. **Findings table:** ID | severity (BLOCKER/HIGH/MED/LOW) | dimension | evidence (file:line) | impact on running a fleet | fix direction. Cross-reference existing issues (#138/#145/#146/#182/#183) where they overlap.
2. **12-factor scorecard:** I–XII, PASS / PARTIAL / FAIL, one-line note each.
3. **One-line verdict:** is QuMint fleet-ready as a horizontally-scaled microservice?
4. **Single biggest architecture risk** (one paragraph).
5. **File GitHub issues** for new findings (search `gh issue list --search "<kw> in:title"` first). Do NOT fix code.

## Honesty rules
- Distinguish "stateless service" from "single-replica singleton wearing a stateless costume."
- A `/metrics` endpoint is not observability if there's no logging/tracing — say so.
- If a fix exists only as an opt-in (e.g. file replay backend), say it's opt-in, not "solved."
- Don't claim a dimension passes because the code compiles; verify the behavior.
