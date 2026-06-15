# ADR-0021: Module decomposition — break up oversized source files

**Status:** Proposed
**Date:** 2026-06-15
**Deciders:** Paul Volosen

---

## Context

Several crates have grown single source files well past a maintainable size.
Measured 2026-06-15:

| File | Lines | Inline `#[cfg(test)]` | Prod lines |
|---|---:|---:|---:|
| `crates/sts-http/src/lib.rs` | 3652 | ~1238 (34%) | ~2414 |
| `crates/qumint-sts-cli/src/main.rs` | 3233 | ~1259 (39%) | ~1974 |
| `crates/sts-jose/src/lib.rs` | 2450 | ~666 (27%) | ~1784 |
| `crates/sts-config/src/lib.rs` | 1385 | ~304 (21%) | ~1081 |
| `crates/sts-verify/src/lib.rs` | 993 | — | — |
| `crates/sts-dpop/src/lib.rs` | 931 | — | — |
| `crates/sts-replay/src/lib.rs` | 699 | — | — |

Test files (separately, and legitimately large because they are the contract
surface): `tests/http_contract.rs` (2920), `tests/fuzz_tests.rs` (802).

This is a maintainability and review-safety problem, not a correctness one. A
concrete symptom: the `may_act` impersonation bug (#228) — a gate function that
existed and was correct, but was wired into only one of two exchange paths in a
3652-line file where both paths live ~100 lines apart amid 175 functions. A
smaller, responsibility-scoped module makes "is this gate applied on every path
that needs it?" answerable by reading one file.

Two distinct causes, treated separately:

1. **Inline unit tests** inflate four files by ~20–40%. Moving them out is
   mechanical and behavior-preserving.
2. **Prod code doing too much per module** — `sts-http/src/lib.rs` holds
   bootstrap, the router, every route handler, error mapping, both exchange
   flows, and all authorization gates in one file.

## Decision

Adopt a per-crate decomposition. Rust lets a crate keep its public API stable
(`pub use` re-exports from `lib.rs`) while moving implementation into submodules,
so **none of this changes the crate's external surface or behavior**.

### Principle: target ≤ ~800 lines per file, split by responsibility not by line count

A file may exceed the target if it is one cohesive responsibility (e.g. a single
state machine); the number is a prompt to look, not a hard gate.

### Phase 1 — move inline tests out (mechanical, zero behavior change)

For each of `sts-http`, `qumint-sts-cli`, `sts-jose`, `sts-config`: extract the
trailing `#[cfg(test)] mod tests { … }` into a sibling file and reference it:

```rust
// at the bottom of lib.rs / main.rs
#[cfg(test)]
mod tests;            // was: mod tests { …1200 lines… }
```
…with the body moved verbatim to `src/tests.rs` (or `src/tests/<area>.rs` split
by theme where a single tests file is itself >800 lines).

Reclaims ~3,500 lines across four files immediately. Each extraction is its own
small PR; `cargo test` output is the proof of equivalence.

### Phase 2 — decompose `sts-http` prod code by responsibility

Target layout (re-exported from `lib.rs` so callers are unaffected):

```
crates/sts-http/src/
├── lib.rs              # crate root: pub use re-exports, module wiring only
├── state.rs            # HttpState, RevocationState (#62), build_state_from_*
├── bootstrap.rs        # build_*_policy, validate_*, serve_from_env, shutdown_signal, bootstrap_check_*
├── router.rs           # pub fn router() + route table
├── error.rs            # HttpError, OAuth error rendering, map_* helpers
├── metadata.rs         # RFC 8414 / RFC 9728 metadata, jwks, openapi, livez/readyz, metrics
├── handlers/
│   ├── token.rs        # token(), token_inner(), dispatch by mode
│   ├── introspect.rs   # RFC 7662
│   └── revoke.rs       # RFC 7009
└── exchange/
    ├── mod.rs          # VerifiedExchange, shared exchange plumbing
    ├── delegation.rs   # exchange_delegation, delegation_client_id
    ├── impersonation.rs# exchange_impersonation
    └── gates.rs        # gate_may_act + the other authorization gates, in ONE place
```

The `gates.rs` consolidation is the structural fix for the #228 class of bug:
every authorization gate lives together, and each exchange path imports and calls
them explicitly — a missing gate on a path becomes visible.

### Phase 3 — decompose the remaining large prod modules

- `qumint-sts-cli/src/main.rs` → `main.rs` (clap `Command` enum + dispatch only)
  + `commands/<subcommand>.rs` (one file per top-level subcommand: `jwks`,
  `key`, `pqc`, `dpop`, `token`, `exchange`, `serve`, `smoke`, `canary`,
  `bootstrap-check`). The clap arg structs move next to their command.
- `sts-jose/src/lib.rs` → split by primitive: `rsa.rs`, `mldsa.rs` (PQC),
  `jws.rs` (compact encode/verify), `jwks.rs`, with `lib.rs` as the trait +
  re-export root.
- `sts-config/src/lib.rs` → `lib.rs` (RuntimeConfig + parse entrypoint) +
  `parse/` submodules grouped by concern (signing, inbound-assertions, replay,
  revocation, dpop).
- `sts-verify`, `sts-dpop`, `sts-replay` (≤ ~1000) — defer; revisit only if they
  cross ~1200 or after Phases 1–2 land.

## Consequences

**Positive**
- Smaller blast radius per review; gates and handlers are findable by filename.
- The #228 failure mode (gate wired into one path, missing on another) becomes
  structurally visible via `exchange/gates.rs`.
- Public API unchanged (`pub use` re-exports), so no downstream churn.

**Negative / cost**
- A burst of file-move PRs; some `git blame` indirection (mitigated:
  `git log --follow`, and a `.git-blame-ignore-revs` entry for pure-move commits).
- Phase 2/3 touch import paths internally; must land while the tree is otherwise
  quiet to avoid merge pain.

## Execution rules

1. **One phase-1 extraction per PR**, behavior-preserving, `cargo test` green.
2. **No logic changes inside a move PR.** Renames/splits only; any behavior fix
   is a separate PR with its own failing-first test (per the
   `qumint-rfc-test-author` methodology).
3. Phase 2 before Phase 3. Do not start Phase 2 until `sts-http`'s inline tests
   are already extracted (Phase 1), so the prod-code split is reviewed without
   1200 test lines in the diff.
4. Track each phase as its own issue; this ADR is the umbrella.

## Status note

Filed alongside the `may_act` impersonation fix (#228), which is the motivating
example. The fix ships independently; this decomposition is deliberately NOT
bundled with it.
