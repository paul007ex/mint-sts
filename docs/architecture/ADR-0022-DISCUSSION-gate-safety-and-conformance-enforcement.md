# ADR-0022 (DISCUSSION): Gate safety + conformance enforcement — how we stop the #228 class of bug

**Status:** DISCUSSION ONLY — no code/CI changes authorized. This doc exists to
frame a decision, not to ship.
**Date:** 2026-06-15
**Deciders:** Paul Volosen (pending)

---

## What actually went wrong (#228), stated plainly

The `gate_may_act` function existed and was correct. It was called in
`exchange_delegation` but **not** in `exchange_impersonation` — two paths ~100
lines apart in a 3652-line file with 175 functions. Nothing structural required
that both exchange paths apply the same authorization gates. The one test that
touched it (`contract_impersonation_ignores_subject_may_act_claim`) **asserted
the buggy behavior** (HTTP 200).

This is not primarily a "Claude was careless" failure. A human reviewer reading
a 3652-line file would miss it too. It is a **structural** failure: the
architecture *allowed* a security gate to be silently absent on one code path,
and the conformance tracking *did not list* the requirement (RFC 8693 §4.4
`may_act` is absent from the conformance CSV entirely).

Therefore the fix is structural + procedural, in four layers, plus a question
about what belongs in shared space.

---

## The four anti-footgun layers (all approved for discussion)

### Layer 1 — Centralized gates + forced application (STS-local)
Move every authorization gate into one home — the new **`sts-exchange` crate**
(per ADR-0023 §0.5 crate-ownership; `crates/sts-exchange/src/gates.rs`) — and
expose a single entry point that BOTH paths must call. The gates return the
transport-neutral `ExchangeError` (also ADR-0023 §0.5), NOT `HttpError`; the HTTP
layer maps `ExchangeError → HttpError` at its boundary.

```rust
/// Every authz gate that applies to an exchange. Both delegation and
/// impersonation MUST route through here; a new gate added to this function is
/// automatically enforced on every path. Lives in `sts-exchange`, transport-free.
fn apply_common_gates(ctx: &ExchangeCtx) -> Result<(), ExchangeError> {
    gate_may_act(ctx.subject_claims, ctx.acting_party)?;
    gate_target_policy(ctx)?;
    gate_subject_binding(ctx)?;
    // ...
    Ok(())
}
```
The acting party differs per path (delegation = actor_token party; impersonation
= authenticated client), so the *input* is path-specific but the *gate set* is
shared. Missing a gate on a path becomes "you didn't call apply_common_gates" —
visible in one place, not an invisible omission 100 lines away.

**Sequencing note (per codex review):** this is a HIGH-risk change — it touches
`/token`/`may_act` and introduces a crate. It lands as ADR-0023 **Phase 4**
(issue #237), gated behind the behavior-preserving Phases 1–3. The interim
Phase-2 step puts the gates in `sts-http/src/exchange/gates.rs` (intra-crate,
still returning `HttpError`); Phase 4 relocates them to `sts-exchange` and swaps
the error type. Both steps keep `gate_may_act` enforced on both paths.

**Share it?** ❌ No. Gates encode RFC 8693 exchange semantics; QuCert/QuCrypt
have no exchange paths. Sharing forces a fake abstraction (violates the
workspace "no cross-project refactor" rule).

### Layer 2 — Gate-coverage test matrix (STS-local)
A single table-driven test asserting **every exchange mode × every gate's reject
case**:

```
modes   = [delegation, impersonation, both]
gates   = [may_act, target_policy, subject_binding, replay, dpop, ...]
for (mode, gate) in modes × gates:
    assert reject-case(mode, gate) -> 4xx, no token
```
A new mode or new gate with no row fails CI. This is the direct regression net
for #228: an impersonation×may_act reject row would have been red before the fix.

**Share it?** ❌ No (data is STS-specific). The *pattern* "enumerate variants ×
invariants" is worth writing into a skill, not shared code.

### Layer 3 — RFC-MUST traceability, ENFORCED (tooling shared, data local)
We already have `docs/requirements/rust-v2-contract-ledger.md` and
`docs/conformance/*.csv`. Two problems:
1. They are **descriptive, not enforced** — hand-maintained, drift silently
   (line ranges already stale after recent edits).
2. **`may_act` (RFC 8693 §4.4) is not in them at all** — an untracked MUST.

Proposal: each MUST row carries a stable `#[test]` name; a CI checker asserts
every MUST-status row links to a test that exists and passes. A MUST with no
linked test fails CI. This makes "is this enforced on every path?" auditable
instead of trusting prose.

**Share it?** ⚠️ **YES — the tool, not the data.** The ledger *format* + the CI
*checker* are identical for qumint-sts, QuCert (X.509/PKIX MUSTs), the future
vault. The ledger *contents* stay per-repo. This is the same split already proven
by `breachsafe-common/release/` (shared script, per-repo invocation). Candidate
home: `breachsafe-common/conformance/` — a `check_rfc_ledger.py` + a ledger
schema, vendored per repo.

### Layer 4 — Differential testing of the two exchange paths (STS-local)
Property test: feed delegation and impersonation the same authz-relevant inputs
and assert they reach the **same allow/deny decision**, except where they are
*specified* to differ (e.g. impersonation omits `act`). Path divergence on a
shared invariant (exactly #228) fails automatically.

**Share it?** ❌ No. "Two exchange paths must agree" is STS-specific.

---

## The shared-space answer (your question), summarized

| Layer | Shared? | Home |
|---|---|---|
| 1 Centralized gates | ❌ | `qumint-sts` — `sts-exchange` crate (Phase 4); interim `sts-http/src/exchange/gates.rs` (Phase 2) |
| 2 Coverage matrix | ❌ (pattern→skill) | `qumint-sts` tests |
| 3 RFC-MUST traceability | ⚠️ **tool yes / data no** | tool → `breachsafe-common/conformance/`; ledger → each repo |
| 4 Differential testing | ❌ | `qumint-sts` tests |

Only **Layer 3's tooling** is genuinely cross-cutting — and it's a strong fit
because the entire platform is RFC-grounded (8693, 9068, 9449, X.509/PKIX, …).
The temptation to "make it all common" is the trap: gates/matrix/differential
are domain logic, and a shared abstraction over unrelated domains is the same
mistake in a different shape.

---

## "How to get Claude to not fuck up again" — the procedural half

Structure prevents the bug; process catches what structure misses. Candidates
(for discussion, not yet adopted):

1. **Failing-first is already the rule** (the `qumint-rfc-test-author` skill).
   #228's lesson: it must apply to *negative space* too — not just "test the
   feature" but "for each RFC MUST, is there a **reject** test on **every** path
   that can violate it?" Layer 2 operationalizes this.
2. **Read code, not docs** (existing user rule) — held here: the bug was found by
   tracing `gate_may_act` call sites in code, not by trusting the ledger (which
   didn't list it).
3. **When code conflicts with an RFC, RFC wins** (existing user rule) — the
   conformance ledger is the encoding of that rule; Layer 3 makes it enforced.
4. **A "gate audit" checklist skill**: when touching any exchange/auth path, the
   skill forces enumerating every gate and confirming each path applies it. This
   is the cheap, today-available mitigation even before Layers 1–4 ship.

## Open questions for the discussion

1. Does Layer 3 tooling go in `breachsafe-common` now, or wait until a 2nd
   consumer (QuCert) actually needs it? (YAGNI vs. set-the-pattern-early.)
2. Is the gate-centralization (Layer 1) worth doing **independently of** the full
   ADR-0021 file-split, since it has security value on its own?
3. Where does the existing (drifting) ledger get reconciled — is that a one-time
   cleanup task before enforcement, or do we enforce-forward only on new MUSTs?
4. How much of this is "skill/process" (cheap, now) vs. "code/CI" (deferred to a
   real workstream)?

## Status

No code, tests, CI, or `breachsafe-common` changes are made by this ADR. It is
the input to the re-arch discussion. ADR-0021 (file decomposition) and this doc
are complementary: 0021 is *where code lives*, 0022 is *what guarantees the
structure enforces*.
