# ADR-0020: Archival of the legacy `qumint` repository

**Status:** Accepted
**Date:** 2026-06-15
**Deciders:** Paul Volosen

---

## Context

ADR-0019 makes `BreachSAFE-Quantum-Platform/qumint-sts` the canonical QuMint STS
repo and designates the legacy `qumint` repo a source snapshot to be archived
once validated. This ADR records the validation performed and the archival
action, so a future reader knows the legacy tree was retired deliberately and
that no work was stranded.

## Pre-archival validation (performed 2026-06-15)

Before touching the legacy repo, every place work could hide was checked against
canonical:

1. **Branches** — all 35 local branches of the legacy repo had their HEADs
   confirmed reachable in canonical (`✓ IN-NEW`). Legacy `main` (`536d7dc`) is an
   ancestor of canonical `main`.
2. **Stashes** — both stashes inspected. The newer
   (`codex-pre-merge-local-metadata-edits`) touches `sts-http` files whose base is
   present in canonical. The older (`WIP on live/e2e-fixes-pqc`) captured **four
   files that existed only on disk / in the stash and were never committed on any
   branch**:
   - `.claude/skills/microservices-architecture-audit/SKILL.md`
   - `.claude/skills/qumint-rfc-test-author/SKILL.md`
   - the two migration-history ADRs (legacy-numbered 0012/0013)
3. **Unreachable (fsck) commits** — all but the stash-companion trio above were
   already reachable in canonical.
4. **GitHub backup** — `paul007ex/qumint` remains intact (not archived) as the
   ultimate off-machine backup.

## Decision

- **Port the four orphaned files into canonical before archival** (done): the two
  skills copied verbatim under `.claude/skills/`; the two migration ADRs preserved
  as ADR-0019 (this series) and recorded here.
- **Rename** the legacy tree `qumint` → `archive-sts-delegate-do-not-use` and move
  it under `archive/`.
- **Leave `paul007ex/qumint` on GitHub** as a read-only historical backup; do not
  delete it. (Optionally archive it on GitHub later.)

## Consequences

**Positive**

- Nothing is stranded: branches, stashes, and uncommitted files all accounted
  for; the only ever-uncommitted artifacts are now in canonical.
- The `archive-…-do-not-use` name makes the retired tree unmistakable locally.
- GitHub history survives independently of the local move.

**Negative**

- Local paths into the old tree break (expected for an archive).
- The GitHub repo `paul007ex/qumint` still exists and could be mistaken for live;
  the canonical repo is `paul007ex/qumint-sts`.
