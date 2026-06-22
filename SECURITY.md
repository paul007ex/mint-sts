# Security Policy

Mint Secure Token Service (STS) is a security-sensitive OAuth 2 token exchange service. Please report
suspected vulnerabilities privately.

## Reporting a Vulnerability

Use GitHub private vulnerability reporting:

https://github.com/paul007ex/mint-sts/security/advisories/new

Do not file a public issue for a suspected vulnerability. Do not include bearer
tokens, subject tokens, actor/client assertions, private keys, Authorization
headers, raw JWTs, raw `jti` values, tenant secrets, or unredacted production
logs in public channels.

If private vulnerability reporting is unavailable, contact the repository owner
through the contact address in `LICENSE` and include only redacted metadata until
a secure exchange channel is agreed.

## Supported Versions

Mint Secure Token Service (STS) is pre-1.0. Security fixes are targeted at the `main` branch and the
latest tagged release candidate, when one exists.

| Version | Supported |
| --- | --- |
| `main` | Yes |
| Latest tagged release candidate | Yes |
| Older tags | No, unless an advisory says otherwise |

## Security Expectations

- RFC 8693 token exchange behavior must preserve the subject/actor boundary.
- Delegation must preserve `sub` for the user and carry `act` for the actor.
- Replay, revocation, signing, trust-anchor validation, and HTTP transport must
  remain separated.
- Runtime secrets must be supplied by the deployment environment, not baked into
  source, images, archives, or public docs.
- Real tenant/release evidence must use a real configured issuer, real
  authenticated subject token, real STS `/token` calls, and redacted outputs.

## Supply-Chain Gates

Release candidates should pass:

```bash
scripts/install_supply_chain_tools.sh
python3 scripts/security_audit_loop.py --strict-supply-chain
python3 scripts/release_readiness_gate.py --mode release \
  --terraform-plan-evidence ./evidence/terraform-plan.md \
  --kubernetes-e2e-evidence ./evidence/kubernetes-e2e.md \
  --real-tenant-evidence ./evidence/real-tenant-sts.md
```

If a strict supply-chain tool is unavailable, document the exact missing tool,
version, and command output in the release issue instead of treating the gate as
passed.
