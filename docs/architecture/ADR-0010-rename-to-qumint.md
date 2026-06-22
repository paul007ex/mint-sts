# ADR-0010: Brand the project as `QuMint STS`

**Status:** Accepted  
**Date:** 2026-06-14  
**Deciders:** Paul Volosen

---

## Context

The Rust STS is the canonical, active product. The repository slug is `qumint-sts`; this ADR governs the public product name and the user-facing naming model.

The name `qumint-sts` carries two problems:

1. **Suffix confusion** — `-rs` implies "Rust port of something else." This is now the primary product, not a port.
2. **Brand inconsistency** — The product family uses the `Qu*` prefix convention: `QuAuthz` (the AS), `QuReddy` (PQC scanner), `QuTunnel` (PQC VPN). The STS is the missing piece in this family and should follow the same pattern.

## Decision

Rename the project to **QuMint STS**.

- **`Qu`** — consistent with the post-quantum product family (`QuAuthz`, `QuReddy`, `QuTunnel`)
- **`Mint`** — describes the core action: it *mints* narrowed, scoped, delegation tokens (OBO tokens with `act` claim)
- Two syllables, easy to say, no acronym to explain

### What QuMint STS is (hold this picture)

An open-source, vendor-neutral analogue of AWS STS `AssumeRole` for the
OAuth/OIDC world. A user logs in once and gets a broad token from an AS (e.g.
`QuAuthz`); an actor (an AI agent, a gateway) needs to call one downstream
service on the user's behalf; `QuMint STS` mints a token narrowed to that one
audience and one scope set, stamped with `act` so every call is attributable to
*both* the user and the actor.

The standards base is RFC 8693 token exchange. The current default/classical
profile is RS256 for lightweight operation. The post-quantum profile is explicit
ML-DSA and requires a PQC-enabled build plus matching runtime configuration.

```mermaid
flowchart LR
    AS[Authorization Server] -->|subject token| Actor[Actor / Gateway]
    Actor -->|POST /token<br/>RFC 8693| STS[QuMint STS]
    STS -->|scoped token<br/>sub=user, act.sub=actor| RS[Resource server]
```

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
- Repository slug and workspace root: `qumint-sts/`
- GitHub repo: `paul007ex/qumint-sts`

### Cargo workspace
- `[workspace.package] name` in root `Cargo.toml`: update description and any name references
- Internal crate names (`sts-cli`, `sts-core`, `sts-http`, etc.) are **not renamed** in this ADR — crate renaming is a separate breaking-change decision tracked in a follow-up issue. The internal crates are implementation detail; the product name is the public face.
- User-facing CLI: `qumint-sts`

### Documentation
All occurrences of `QuMint STS`, `qumint-sts`, `sts-delegate`, and `STS-delegate` in:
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
- The branding change is mostly mechanical and needs a coordinated docs pass
- External links to the repo may still show historical slug text where GitHub redirects are involved
