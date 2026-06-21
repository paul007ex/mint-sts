---
name: qumint-rfc-test-author
description: >-
  Author RFC-grounded, failing-first regression tests for QuMint (the Rust RFC 8693 STS)
  and decide whether a reported "bug" is a real conformance violation, a derived requirement,
  or spec-conformant behavior that must NOT be changed. Use when fixing or validating any
  STS protocol bug/issue, before closing an issue, or when a report cites an RFC. Classifies
  normative force against the vendored RFC text, picks the right test layer, and writes a
  paired failing+regression test. Prevents two failure modes seen in this repo: closing issues
  without a regression test, and overclaiming RFC conformance for what are actually design choices.
---

# qumint-rfc-test-author

Author RFC-grounded, failing-first tests for QuMint and classify whether a reported bug is
real before touching code. This skill exists because two failure modes have actually happened
in this repo:

1. Issues closed as **COMPLETED** without the fix landing (no regression test caught it).
2. Issues framed as **"RFC requires MUST"** when the RFC is silent or the current behavior is
   spec-conformant — "fixing" them would *violate* the spec (e.g. RFC 8693 Fig. 9 shows a
   valid `may_act` with `sub` only and no `iss`).

The rule: **we fix genuine bugs; when a reported bug conflicts with the RFC, we stay with the RFC.**

## Production MCP/gateway invariant

For MCP, FastMCP, agentgateway, or gateway-exchange work, default to the production
gateway-driven contract:

- RFC 9728 protected-resource metadata and `WWW-Authenticate` challenges are
  gateway-owned client-facing behavior.
- QuMint STS remains the RFC 8693 token service. It exposes `POST /token` and
  must not grow `/gateway_exchange` or MCP protected-resource routes.
- The gateway validates the broad subject token, calls QuMint STS, strips the
  original bearer, and forwards exactly one scoped QuMint-issued token.
- FastMCP/MCP backends are resource servers and must validate QuMint
  issuer/JWKS/audience/scope/preserved `sub`/`act.sub`.
- Server-driven OBO or subject-token passthrough is a lab/legacy exception only;
  do not treat it as release-readiness evidence.

## Vendored RFC text — the only quotable source

Quote a clause as normative **only** if it is vendored under
`docs/conformance/rfc-sources/`. Currently present:
`rfc7523.txt`, `rfc8414.txt`, `rfc8693.txt`, `rfc8725.txt`, `rfc9068.txt`, `rfc9449.txt`.

If the governing RFC is **not** vendored (e.g. RFC 6749, 7009, 7662, 9700), say
"quoted from published RFC, not vendored" and **downgrade** the claim to *derived*. Offer to
vendor the text. Never invent or paraphrase a clause as if it were the normative text.

## Step 1 — Classify normative force BEFORE writing any test

Read the cited section in the vendored text (`grep` the section number / keyword) and put the
requirement in exactly one bucket:

| Bucket | Meaning | What you write |
|---|---|---|
| **Direct MUST/SHALL** | A literal MUST/SHALL/MUST NOT in vendored text | Quote file + the verbatim sentence. This is a true conformance bug. |
| **Derived / transitive** | OPTIONAL/SHOULD here + a referenced duty elsewhere (e.g. 8693 §2.1 → 6749 §3.3) | Cite both; say "derived". Strong but not a direct MUST. |
| **RFC-silent / design decision** | RFC permits or doesn't address it | Say so explicitly. Name the alternative valid resolutions (incl. **WONTFIX** / invert the test). |
| **Spec-conformant as-is** | RFC example/clause shows current behavior is valid | The report is wrong. **Do not change the code.** Close with the RFC citation. |

**Never frame a fail-closed hardening as "the RFC requires it."** If the RFC is silent, the
fix is a secure-by-default *choice* justified by QuMint's own policy (`CLAUDE.md`: explicit,
fail-closed, no hidden fallback) — label it `hardening-non-rfc`, not a conformance bug.

Worked precedents from this repo:
- **#158** absent `scope` → derived (8693 §2.1 OPTIONAL + 6749 §3.3 "MUST use default"). Real, fixed.
- **#151** `may_act` without `iss` → **spec-conformant** (Fig. 9). Closed; fixing it would violate §4.4.
- **#169** issuer-scoped replay key → RFC-silent (9449 §11.1 scopes to "same context"). Closed as not-required.
- **#223/#146/#212** multi-replica shared state → RFC-silent/disclaimed (9449 §11.1 "may not be feasible"; 8693 §2.1 disclaims revocation propagation). Kept open as `hardening-non-rfc`.
- **#210** k8s probes → not RFC-governed (8414 silent). Real ops bug; fixed with a manifest-lint test.

## Step 2 — Pick the test layer by where the seam is

| Seam | Layer | How |
|---|---|---|
| Pure policy fn (scope, act, claim shaping) | `unit` | `#[test]` in the crate's `mod tests` (`use super::*`). e.g. `sts-core`. |
| Config coherence / fail-closed default | `config-default` | `ConfigSource::from_pairs([...])` → `RuntimeConfig::from_source` → assert `Err(ConfigErrorKind::...)` with the right `.key`. |
| HTTP request/response contract | `http-contract` | `#[tokio::test]`, drive `router(state)` with `tower::ServiceExt::oneshot`; or extend `crates/sts-http/tests/http_contract.rs` (has full JWT-signing fixtures). |
| Cross-replica invariant (replay/revocation) | `integration-multi-instance` | Build two `HttpState`; act on A, assert on B. |
| Ops wiring (k8s manifests, TF) | `manifest-lint` | String-assert the file. **Do not add a YAML/JSON parse dependency** — none is in the workspace. See `crates/sts-http/tests/k8s_manifest_lint.rs`. |

## Step 3 — Write the PAIR: failing assertion + regression guard

Always write both:
- the **negative/absent** case that fails on today's tree (the bug), and
- a **positive regression guard** for the still-valid path that must keep working.

Distinguish **absent** (`None` → default) from **present-but-empty** (`Some("")`/whitespace →
often still invalid). Collapsing them is itself a common bug class here.

A **compile error from a deliberate signature/seam change counts as the failing-first signal**
(e.g. adding an issuer param changes `dpop_replay_key` arity → the 3-arg test won't compile until
the fix lands). State explicitly *why* it fails today.

## Step 4 — Verify the sketch against real signatures BEFORE claiming it compiles

`grep` the actual struct fields, fn arity, and helper names. Past research flagged
`HttpState.signer`, `MintedClaims::new` arity, and a typed-sign helper as compile risks. If a
helper doesn't exist, drive the real endpoint instead of inventing one.

## Step 5 — If the seam doesn't exist yet, say "blocked on #N"

Don't assert against an API that isn't there (e.g. #212's shared-revocation guard is blocked on
#146 adding a `RevocationStore` seam). Mark it blocked rather than writing a test that can't compile.

## Step 6 — Run the full mandated gate before claiming done

```
cargo fmt --all --check
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test --workspace
cargo test --workspace --all-features
python3 scripts/security_audit_loop.py
```
For deploy changes also run `terraform fmt -check` and `terraform validate` in the changed module.

## Four recurring smells to flag in any STS review

1. **Fail-open default / silent fallback** — absent/unconfigured input degrades to permissive.
2. **Absent treated as satisfied** — an OPTIONAL field, when missing, skips the check instead of
   applying the default or rejecting.
3. **Single-process state assumed across replicas** — replay/revocation split-brain at scale.
4. **Stale ops wiring** — config/manifest points at the wrong endpoint while the right one exists.

## Do not

- Do not close a bug without a failing-first regression test that fails on the current tree.
- Do not quote a clause as normative unless it is vendored under `docs/conformance/rfc-sources/`.
- Do not call a fail-closed hardening an "RFC requirement".
- Do not add a YAML/JSON parsing dependency for a manifest/config assertion — string-assert.
- Do not "fix" behavior the RFC shows is valid; close the issue with the citation instead.
