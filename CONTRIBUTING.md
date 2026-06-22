# Contributing to Mint Secure Token Service (STS)

Mint Secure Token Service (STS) is a source-available security product under the Elastic License 2.0.
Contributions are welcome when they preserve the license, protocol boundaries,
and release-readiness rules in this repository.

## Before Opening Work

- Use a GitHub issue for substantive changes.
- For protocol, security, deployment, or release changes, cite the relevant RFC,
  ADR, or issue acceptance criteria.
- Do not include bearer tokens, subject tokens, assertions, private keys,
  Authorization headers, raw JWTs, raw `jti` values, tenant secrets, or local
  `.env` files in commits, logs, screenshots, or issue comments.
- Keep `sts-http` thin: RFC 8693 token exchange, STS-issued token lifecycle,
  metadata, JWKS, health, readiness, and optional metrics. Gateway, MCP,
  resource-server, and adapter behavior belongs outside this crate unless a
  tracked issue explicitly narrows the boundary.

## Development Setup

```bash
rustup update stable
cargo fmt --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
python3 scripts/security_audit_loop.py
```

Run focused crate tests while iterating, then run the workspace and secure Rust
loop before review. For release or supply-chain work, install the pinned tools
and run strict mode:

```bash
scripts/install_supply_chain_tools.sh
python3 scripts/security_audit_loop.py --strict-supply-chain
```

## Release-Readiness Evidence

Use the readiness gate for release-candidate evidence:

```bash
python3 scripts/release_readiness_gate.py --mode local
```

Release mode fails closed unless release-required external evidence is supplied:

```bash
python3 scripts/release_readiness_gate.py --mode release \
  --terraform-plan-evidence ./evidence/terraform-plan.md \
  --kubernetes-e2e-evidence ./evidence/kubernetes-e2e.md \
  --real-tenant-evidence ./evidence/real-tenant-sts.md
```

Do not present fixture, canary, generated-token, or synthetic-issuer tests as
real-tenant or release-readiness evidence.

## Pull Request Expectations

- Keep changes focused and issue-linked.
- Include accepted-path and rejected-path tests for token issuance, signing,
  JWKS publication, replay, revocation, client authentication, and discovery
  metadata changes.
- Preserve crate layering and avoid hidden environment reads in library imports.
- Keep docs honest about shipped artifacts. Do not claim GHCR, Homebrew,
  crates.io, Windows, PyPI, TEE, KMS/HSM, or production HA support until the
  artifact or provider exists and is verifiable.
- Redact secrets in all evidence.

## Security Reports

Do not open public issues for vulnerabilities. Follow `SECURITY.md`.
