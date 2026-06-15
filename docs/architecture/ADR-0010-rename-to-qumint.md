# ADR-0010: Rename project from `qumint-sts` to `QuMint STS`

**Status:** Accepted  
**Date:** 2026-06-14  
**Deciders:** Paul Volosen

---

## Context

The project was originally named `qumint-sts` as a Rust port of the Python `sts-delegate` library. The Python version has since been archived (`archive-sts-delegate-python`). The Rust implementation is now the canonical, active product and supersedes the Python version entirely.

The name `qumint-sts` carries two problems:

1. **Suffix confusion** — `-rs` implies "Rust port of something else." This is now the primary product, not a port.
2. **Brand inconsistency** — The product family uses the `Qu*` prefix convention: `QuAuthz` (the AS), `QuReddy` (PQC scanner), `QuTunnel` (PQC VPN). The STS is the missing piece in this family and should follow the same pattern.

## Decision

Rename the project to **QuMint STS**.

- **`Qu`** — consistent with the post-quantum product family (`QuAuthz`, `QuReddy`, `QuTunnel`)
- **`Mint`** — describes the core action: it *mints* narrowed, scoped, delegation tokens (OBO tokens with `act` claim)
- Two syllables, easy to say, no acronym to explain

### What QuMint STS is (hold this picture)

An open-source, vendor-neutral, post-quantum-first analogue of AWS STS `AssumeRole` for the OAuth/OIDC world. A user logs in once and gets a broad token from an AS (e.g. `QuAuthz`); an actor (an AI agent, a gateway) needs to call one downstream service on the user's behalf; `QuMint STS` mints a token narrowed to that one audience and one scope set, stamped with `act` so every call is attributable to *both* the user and the actor. Standards-based (RFC 8693), PQC-first (ML-DSA-65 default), stateless.

### Relationship to the `Qu*` family

```
QuAuthz  →  issues upstream broad token (Authorization Server)
    ↓
QuMint STS   →  narrows it via RFC 8693 exchange (this project)
    ↓
Resource server / MCP tool server  →  consumes the scoped token
```

`QuReddy` audits the PQC posture of the whole stack.  
`QuTunnel` secures the network layer.

## What changes

### Repository / directory
- Directory: `qumint-sts/` → `qumint-sts/`
- GitHub repo: `paul007ex/qumint-sts` → `paul007ex/qumint-sts`

### Cargo workspace
- `[workspace.package] name` in root `Cargo.toml`: update description and any name references
- Internal crate names (`sts-cli`, `sts-core`, `sts-http`, etc.) are **not renamed** in this ADR — crate renaming is a separate breaking-change decision tracked in a follow-up issue. The internal crates are implementation detail; the product name is the public face.
- Binary name `sts-cli` → `qumint-sts` (the user-facing CLI)

### Documentation
All occurrences of `qumint-sts`, `sts-delegate`, and `STS-delegate` in:
- `README.md`
- `docs/` tree (architecture, conformance, operations, reference, requirements)
- `AGENTS.md`, `CLAUDE.md` equivalents
- Kubernetes manifests (`deploy/kubernetes/`)
- `openapi.json` (info.title, description)
- GitHub issue templates (`.github/`)
- Release workflow (`.github/workflows/release.yml`)
- `docker-compose-*.yml`

### Code comments and strings
- Module-level doc comments (`//!`) in each crate that mention `qumint-sts`
- `env!("CARGO_PKG_NAME")` references (will update automatically once Cargo.toml changes)
- Version string in `GET /version` or `GET /.well-known/oauth-authorization-server` `info` field

### What does NOT change in this ADR
- Internal crate names (`sts-core`, `sts-http`, `sts-jose`, etc.) — tracked separately
- Environment variable names (`IDP_ISSUER`, `ACTOR_IDS`, etc.) — these are operator-facing config, a breaking change requiring a migration guide
- RFC citations, protocol behavior, or any functional code

## Affected files (173 occurrences across 48 files as of 2026-06-14)

Key files requiring changes:

| File | Change |
|---|---|
| `Cargo.toml` (workspace) | description, binary name |
| `README.md` | title, all name references |
| `AGENTS.md` | project name |
| `crates/sts-cli/src/main.rs` | binary description strings |
| `crates/sts-http/openapi.json` | `info.title`, `info.description` |
| `crates/sts-http/src/lib.rs` | doc comments |
| `crates/sts-core/src/lib.rs` | doc comments |
| `crates/sts-config/src/lib.rs` | doc comments |
| `crates/sts-jose/src/lib.rs` | doc comments |
| `crates/sts-dpop/src/lib.rs` | doc comments |
| `crates/sts-verify/src/lib.rs` | doc comments |
| `crates/sts-replay/src/lib.rs` | doc comments |
| `deploy/kubernetes/*.yaml` | image name, labels, namespace |
| `docs/**/*.md` | all prose references |
| `.github/workflows/release.yml` | workflow name, artifact names |
| `.github/ISSUE_TEMPLATE/config.yml` | repo references |
| `docker-compose-*.yml` | service names |

## Consequences

**Positive:**
- Brand consistency across the `Qu*` product family
- Name describes the product action, not its implementation language
- Cleaner separation from the archived Python predecessor
- GitHub repo `paul007ex/qumint-sts` is available and unambiguous

**Negative:**
- GitHub repo rename invalidates all existing clone URLs (GitHub redirects for a period, but forks and CI integrations need updating)
- 173 occurrences to update — mechanical but large
- Any external links to `paul007ex/qumint-sts` issues/PRs continue to work via GitHub redirect but will show the old name until GitHub removes the redirect

## Implementation order

1. File this ADR (done)
2. Rename GitHub repo via GitHub Settings
3. Rename local directory: `qumint-sts/` → `qumint-sts/`
4. Update workspace `CLAUDE.md` table
5. Bulk rename in docs + comments (can be a single PR)
6. Update binary name in `Cargo.toml` + `sts-cli/src/main.rs`
7. Update Kubernetes manifests and docker-compose files
8. Update `openapi.json` info block
9. Tag as `v0.1.0-qumint-sts` to mark the rename milestone
10. Follow-up issue: decide whether to rename internal crates (`sts-*` → `qumint-sts-*`)
