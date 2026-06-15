# ADR-0019: QuMint STS canonical repository and BreachSAFE cutover

**Status:** Accepted (supersedes the migration-history ADRs originally numbered
0012/0013 in the legacy `qumint` repo)
**Date:** 2026-06-15
**Deciders:** Paul Volosen

---

## Context

QuMint STS began as a Rust port and is now the active STS product with its own
issue queue, CI, worktrees, deployment docs, and architecture notes. The
BreachSAFE Quantum Platform tree holds conceptually adjacent Rust projects
(`breachsafe-crypto-rs`/QuCrypt, `breachsafe-pki-rs`/QuCert,
`breachsafe-qureddy`/QuReddy), so grouping QuMint alongside them is easier to
reason about.

Two ADRs were authored in the legacy `qumint` repository to stage this:

- The first kept `qumint` canonical and treated BreachSAFE as a sibling, to
  avoid split-brain source control.
- The second proposed *copying* QuMint into the BreachSAFE tree as `qumint-sts`
  so naming could be normalized before any final cutover, with an explicit
  migration rule: any fix or rename in one tree must be carried to the other
  until one side is formally retired.

Those ADRs lived only in the legacy repo's working tree / a stash and were never
committed, so they would have been lost on archival. They are preserved here
because they record *why* `qumint-sts` exists and the rule that governed the
transition.

## Decision

`BreachSAFE-Quantum-Platform/qumint-sts` (GitHub `paul007ex/qumint-sts`) is the
**canonical** QuMint STS repository.

- The legacy `qumint` repo (GitHub `paul007ex/qumint`) is the **source
  snapshot**, retained until the copy is validated, then archived.
- Before archival, every branch, stash, and uncommitted file in the legacy repo
  is verified to be reachable in the canonical repo (see ADR-0020).
- Product name in cross-product discussion: **QuMint STS**.
- No second long-lived fork: once validated, the legacy tree is renamed
  `archive-sts-delegate-do-not-use` and moved under `archive/`.

## Consequences

**Positive**

- BreachSAFE grouping matches how the rest of the platform is organized.
- A single canonical source of truth; no ongoing two-tree sync burden.
- Migration history and the carry-fixes rule are preserved in-tree.

**Negative**

- Issue numbers/PR links from the legacy GitHub repo (`paul007ex/qumint`) remain
  on the old repo; cross-references must point there for history.
- A future umbrella migration still needs its own explicit plan.

## Repository-discovery note (carried from the legacy ADR)

`rg --files` will not show ignored/local files such as `CLAUDE.md` because
`.gitignore` excludes them. Use `rg --files --hidden --no-ignore` or `find` when
you need hidden/ignored local context.
