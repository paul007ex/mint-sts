# Mint Secure Token Service (STS)

OAuth 2.0 Security Token Service for RFC 8693 token exchange.

[![Rust](https://img.shields.io/badge/Rust-2024-f74c00?logo=rust&logoColor=white)](Cargo.toml)
[![RFC 8693](https://img.shields.io/badge/RFC-8693%20Token%20Exchange-2f80ed)](docs/conformance/rfc8693-token-exchange-matrix.csv)
[![DPoP](https://img.shields.io/badge/RFC-9449%20DPoP-7b61ff)](crates/sts-dpop)
[![JOSE](https://img.shields.io/badge/JOSE-JWK%20%7C%20JWKS%20%7C%20JWS-0f766e)](crates/sts-jose)
[![License](https://img.shields.io/badge/license-Elastic%202.0-111827)](LICENSE)

Mint Secure Token Service (STS) exchanges a validated upstream access token and
authorized actor/client context for a narrower downstream access token. The
common path is OAuth 2.0 Token Exchange / on-behalf-of flow: an identity
provider such as Okta authenticates the user, a gateway or trusted actor calls
Mint STS, and the resource server receives only the scoped STS-issued token it
should accept.

Mint STS owns token exchange, DPoP sender-constrained tokens, signing, replay,
revocation, introspection, JWKS, and authorization-server metadata. The gateway
owns edge authentication, MCP protected-resource metadata, route policy, and
business request shaping.

## Contents

1. [What It Does](#what-it-does)
2. [Architecture At A Glance](#architecture-at-a-glance)
3. [Okta And OBO Mapping](#okta-and-obo-mapping)
4. [Quick Start](#quick-start)
5. [REST Token Exchange](#rest-token-exchange)
6. [Python Client](#python-client)
7. [Configuration](#configuration)
8. [Docker](#docker)
9. [Kubernetes And Terraform](#kubernetes-and-terraform)
10. [HTTP Surface](#http-surface)
11. [Token Claims](#token-claims)
12. [Operator CLI](#operator-cli)
13. [Validation](#validation)
14. [Packages And Install Surfaces](#packages-and-install-surfaces)
15. [Release Shape](#release-shape)
16. [Security Boundaries](#security-boundaries)
17. [Workspace Layout](#workspace-layout)
18. [Documentation Map](#documentation-map)

## What It Does

Mint STS implements the OAuth 2.0 Token Exchange grant from RFC 8693 for
access-token-to-access-token exchange.

| Capability | Status |
| --- | --- |
| RFC 8693 token exchange | `POST /token` accepts form-encoded token-exchange requests. |
| Delegation | Preserves the user as `sub` and records the actor in `act.sub`. |
| Impersonation | Supported only through explicit policy; minted token omits `act`. |
| Downscoping | Resolves target audience/resource and narrows scopes by policy. |
| DPoP proof validation | Validates token-endpoint DPoP proofs for method, URI, nonce/replay, key, and timing. |
| Sender-constrained tokens | Can bind minted access tokens to the DPoP public-key thumbprint with `cnf.jkt`. |
| Client authentication | Supports private-key JWT for token, introspection, and revocation callers. |
| Discovery metadata | Publishes authorization-server metadata for the configured STS issuer. |
| JWKS | Publishes public STS signing keys at `/jwks`. |
| Introspection | Implements authenticated online validation for STS-issued access tokens. |
| Revocation | Revokes STS-issued access tokens by bounded token fingerprint. |
| Replay control | Supports in-memory, file-backed, and feature-gated Redis/Valkey state. |
| Local packaging | Builds `mint-sts-cli` archives with checksums and SPDX SBOMs. |
| Python package | Thin local client SDK that calls the Rust STS service over RFC 8693 HTTP. |

## Architecture At A Glance

```mermaid
flowchart LR
    AS[Authorization Server<br/>configured issuer]
    MCP[MCP Client<br/>or agent app]
    RP[Agent Gateway<br/>or relying party]
    STS[Security Token Service<br/>Mint STS]
    RS[Resource Server<br/>API or MCP backend]

    AS -->|subject access token| MCP
    MCP -->|request with subject token| RP
    RP -->|RFC 8693 POST /token| STS
    STS -->|scoped STS access token| RP
    RP -->|Bearer or DPoP-bound STS token| RS
    STS -. verifies subject token with configured trust material .-> STS
    RS -. optional POST /introspect .-> STS

    classDef issuer fill:#fee2e2,stroke:#dc2626,color:#111827
    classDef gateway fill:#dcfce7,stroke:#16a34a,color:#052e16
    classDef sts fill:#e0f2fe,stroke:#0284c7,color:#0c4a6e
    classDef resource fill:#fef9c3,stroke:#ca8a04,color:#422006
    class AS issuer
    class MCP,RP gateway
    class STS sts
    class RS resource
```

Delegation keeps the user identity and makes the actor explicit:

```json
{
  "iss": "https://sts.example.com",
  "sub": "user@example.com",
  "aud": "api://orders",
  "scope": "orders.read",
  "act": {
    "sub": "agentgateway"
  },
  "client_id": "agentgateway"
}
```

## Okta And OBO Mapping

In the common Okta-backed OBO path, an MCP client or agent app obtains or holds
a subject access token from Okta, then an agent gateway or relying party calls
Mint STS to obtain the downscoped downstream token. The upstream authorization
leg is external context; Mint STS starts at `POST /token`.
For the canonical full E2E swimlanes with explicit ownership boxes, see
[`docs/architecture/obo-packet-flows.md`](docs/architecture/obo-packet-flows.md).

```mermaid
sequenceDiagram
    autonumber
    actor User as Resource Owner / user
    participant Browser as Browser / user agent
    participant AS as Authorization Server / configured issuer
    participant MCP as MCP Client / agent app
    participant RP as Agent Gateway / relying party
    participant STS as Mint STS token endpoint
    participant RS as Resource Server API or MCP backend

    rect rgb(239, 246, 255)
    User->>MCP: Start tool or resource action
    MCP->>Browser: Launch or resume upstream login when needed
    Browser->>AS: External auth flow such as /authorize with PKCE
    AS-->>MCP: Subject access token with iss, sub, aud api://obo, scp
    end
    rect rgb(220, 252, 231)
    MCP->>RP: MCP/API request carrying upstream subject token
    RP->>STS: POST /token grant_type token-exchange
    Note over RP,STS: subject_token from issuer, actor_token for delegation, audience api://chat-mcp, scope chat.read
    RP->>STS: DPoP proof when sender-constrained or target policy requires it, plus optional client_assertion
    end
    rect rgb(254, 226, 226)
    STS->>AS: Load configured issuer JWKS/trust material at bootstrap
    AS-->>STS: Public issuer signing keys
    end
    rect rgb(224, 242, 254)
    STS->>STS: Validate subject iss, aud, exp, signature, actor, target, scope, replay, DPoP
    end
    rect rgb(220, 252, 231)
    STS-->>RP: access_token with iss Mint STS, sub preserved, aud api://chat-mcp, act.sub, cnf.jkt when DPoP-bound
    RP->>RS: MCP or API call with Authorization scoped STS token
    end
    rect rgb(254, 249, 195)
    RS->>STS: Optional POST /introspect with token and client_assertion
    STS-->>RS: active true or false
    end
```

The upstream issuer token and downstream STS token intentionally have different
claim shapes:

```json
{
  "incoming_subject_token": {
    "iss": "https://issuer.example.com/oauth2/default",
    "sub": "00u-example-user",
    "aud": "api://obo",
    "scp": ["openid", "profile", "email"],
    "cid": "spa-or-gateway-client"
  },
  "mint_sts_access_token": {
    "iss": "https://sts.example.com",
    "sub": "00u-example-user",
    "aud": "api://chat-mcp",
    "scope": "chat.read",
    "act": {
      "sub": "chat-mcp"
    },
    "client_id": "chat-mcp",
    "cnf": {
      "jkt": "base64url-jwk-thumbprint-when-dpop-bound"
    }
  }
}
```

| RFC 8693 field | Mint STS usage |
| --- | --- |
| `subject_token` | Fresh upstream user/workload access token from the configured issuer. |
| `subject_token_type` | `urn:ietf:params:oauth:token-type:access_token` for the supported profile. |
| `actor_token` | Delegation context naming the gateway or actor. This is separate from client authentication. |
| `actor_token_type` | `urn:ietf:params:oauth:token-type:jwt` when actor assertions are used. |
| `client_assertion` | Optional private-key JWT client authentication for the token endpoint caller. |
| `audience` or `resource` | Downstream target selected by policy. |
| `scope` | Requested downstream scope; Mint STS narrows by target policy. |

When actor subject binding is enabled, the actor assertion includes
`sub_tok_hash = base64url(SHA-256(subject_token))`. Mint STS rejects an actor
assertion that is not bound to the submitted subject token.

DPoP proof validation is always available on the token endpoint. A request
without a `DPoP` header mints a Bearer token. A request with a valid RFC 9449
proof mints a DPoP token and includes `cnf.jkt` in the minted access token.
Malformed, mismatched, duplicate, or replayed DPoP proofs fail closed. Current
behavior is selected by the individual request unless target policy sets
`require_dpop=true` for the requested audience/resource. That policy is
recommended for MCP and other high-risk targets whose resource servers validate
DPoP proofs on protected requests. For the real Okta + installed Python SDK +
DPoP proof swimlane, see
[`docs/conformance/live-okta-obo-lab.md`](docs/conformance/live-okta-obo-lab.md#real-python-dpop-swimlane).

## Quick Start

Use the installed CLI when working from a release archive or packaged binary:

```bash
mint-sts-cli --help
mint-sts-cli bootstrap-check
mint-sts-cli serve
```

From a source checkout, the equivalent developer commands are:

```bash
rustup update stable
cargo run -p mint-sts-cli -- --help
cargo run -p mint-sts-cli -- bootstrap-check
cargo run -p mint-sts-cli -- serve
```

Run deterministic tests:

```bash
cargo fmt --all --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
python3 scripts/security_audit_loop.py
```

`bootstrap-check` loads the same runtime configuration as `serve`, validates
keys and trust anchors, checks replay/revocation policy, and exits before
binding a socket.

## REST Token Exchange

Keep live tokens and assertions in local files and print only status, decoded
non-secret claims, and token hash prefixes:

```bash
export STS_TOKEN_ENDPOINT="http://127.0.0.1:8888/token"
export SUBJECT_TOKEN_FILE="$PWD/.secrets/okta-subject.jwt"
export ACTOR_TOKEN_FILE="$PWD/.secrets/actor.jwt"
export CLIENT_ASSERTION_FILE="$PWD/.secrets/client-assertion.jwt"
export TOKEN_RESPONSE_FILE="$PWD/.local/tokens/token-response.raw.json"

mkdir -p "$(dirname "$TOKEN_RESPONSE_FILE")"

curl --fail-with-body -sS -X POST "$STS_TOKEN_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -o "$TOKEN_RESPONSE_FILE" \
  -w "http_status=%{http_code}\n" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token@$SUBJECT_TOKEN_FILE" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "actor_token@$ACTOR_TOKEN_FILE" \
  --data-urlencode "actor_token_type=urn:ietf:params:oauth:token-type:jwt" \
  --data-urlencode "client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer" \
  --data-urlencode "client_assertion@$CLIENT_ASSERTION_FILE" \
  --data-urlencode "audience=api://orders" \
  --data-urlencode "scope=orders.read"
```

Print safe response metadata:

```bash
jq '{token_type, issued_token_type, expires_in, scope}' "$TOKEN_RESPONSE_FILE"
```

Print decoded, non-secret JWT proof:

```bash
python3 - "$TOKEN_RESPONSE_FILE" <<'PY'
import base64
import hashlib
import json
import sys


def b64url_json(segment):
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded))


response_path = sys.argv[1]
response = json.load(open(response_path, encoding="utf-8"))
access_token = response["access_token"]
header_segment, payload_segment, _signature_segment = access_token.split(".", 2)
header = b64url_json(header_segment)
claims = b64url_json(payload_segment)

print("access_token_sha256_prefix=" + hashlib.sha256(access_token.encode()).hexdigest()[:16])
print("alg=" + str(header.get("alg")))
print("typ=" + str(header.get("typ")))
print("iss=" + str(claims.get("iss")))
print("aud=" + json.dumps(claims.get("aud")))
print("scope=" + str(claims.get("scope")))
print("subject_sha256_prefix=" + hashlib.sha256(str(claims.get("sub", "")).encode()).hexdigest()[:16])
print("act.sub=" + str((claims.get("act") or {}).get("sub")))
print("client_id=" + str(claims.get("client_id")))
print("cnf_jkt_present=" + str(bool((claims.get("cnf") or {}).get("jkt"))).lower())
PY
```

Use [`scripts/real_okta_curl_e2e.sh`](scripts/real_okta_curl_e2e.sh) for the
checked-in live-tenant proof harness. It exercises Bearer exchange,
introspection, revocation, replay rejection, DPoP-bound exchange, DPoP rejection,
and invalid-target rejection while redacting raw tokens and assertions.

## Python Client

Python applications use `mint_sts` as a typed HTTP client SDK for the running
Rust service. The Python package does not run a second STS implementation, hold
signing keys, or own replay/revocation state. See
[`python/README.md`](python/README.md) and
[`examples/python/README.md`](examples/python/README.md) for the file-backed
client quickstart and redacted output shape.

## Configuration

Mint STS does not ship tenant, issuer, key, Redis, or target-policy defaults in
source code. Production deployments should provide explicit values through
environment variables, mounted files, or a secret manager.

Required runtime inputs include:

| Setting | Purpose |
| --- | --- |
| `IDP_ISSUER` or `OKTA_ISSUER` | Expected issuer for subject tokens. |
| `EXPECTED_SUBJECT_AUD` | Expected subject-token audience. |
| `STS_SUBJECT_TOKEN_SIGNING_ALGS` | Allowed subject-token JWS algorithms. |
| `OBO_STS_ISSUER` | Public issuer for minted STS tokens and metadata. |
| `OBO_STS_KEY_FILE` | Private STS signing key file. |
| `ACTOR_IDS` or `GATEWAY_ACTOR_ID` | Authorized actor identities. |
| `ACTOR_JWKS_FILE` | Actor-token trust anchor. |
| `CLIENT_JWKS_FILE` | Client-auth trust anchor when client authentication is required. |
| `TARGET_POLICY_JSON` or target-policy file/env inputs | Downstream audiences, scopes, actor/client bindings, and `require_dpop` target hardening. |

Common local settings:

```bash
STS_HTTP_ADDR=127.0.0.1:8888
STS_SIGNING_ALG=RS256
STS_REPLAY_BACKEND=memory
STS_REVOCATION_BACKEND=memory
STS_ENABLE_METRICS=false
```

For shared deployments, use a shared replay/revocation backend:

```bash
STS_REPLAY_BACKEND=file
STS_REPLAY_DIR=/var/lib/mint-sts/replay
STS_REVOCATION_BACKEND=file
STS_REVOCATION_DIR=/var/lib/mint-sts/revocation
```

File-backed state must live on storage with atomic create-new semantics. Redis
or Valkey support is feature-gated and intended for multi-replica deployments
that need shared replay and revocation state.

## Docker

Build and smoke the local image:

```bash
python3 scripts/check_docker_profiles.py
docker build -t mint-sts:local .
scripts/docker_smoke.sh mint-sts:local
docker run --rm mint-sts:local --help
```

Build an image with Redis/Valkey state support:

```bash
docker build --build-arg CARGO_FEATURES=redis-state -t mint-sts:ha-local .
```

Run with runtime configuration and mounted secrets:

```bash
docker run --rm -p 8888:8888 \
  --env-file sts.env \
  -v "$PWD/secrets:/run/secrets/sts:ro" \
  mint-sts:local serve
```

The image runs as a non-root `sts` user. Key and JWKS files must be readable by
that user or by a compatible group.

For a complete real-tenant local Docker proof with fresh actor/client
assertions, DPoP proofs, mounted secrets, and redacted expected output, see
[`docs/operations/docker-real-okta-runbook.md`](docs/operations/docker-real-okta-runbook.md).

## Kubernetes And Terraform

Reference deployment assets live under `deploy/`:

| Path | Purpose |
| --- | --- |
| `deploy/kubernetes/` | Raw namespace, ConfigMap, Secret template, Deployment, Service, and Ingress manifests. |
| `deploy/terraform/kubernetes/` | Terraform module for the same Kubernetes runtime contract. |

The references mount configuration and secrets at runtime. They do not bake
tenant data, private keys, target policy, or issuer values into images.

Keep `replicas=1` unless replay and revocation use a shared backend. Multi-replica
rollout proof must show that replay, revocation, readiness, secret rotation, and
pod logs behave correctly.

## HTTP Surface

| Endpoint | Purpose |
| --- | --- |
| `POST /token` | RFC 8693 token exchange. |
| `GET /jwks` | Public STS signing keys. |
| `GET /.well-known/oauth-authorization-server` | Authorization-server metadata for the STS issuer. |
| `POST /introspect` | RFC 7662-style active/inactive validation for STS-issued access tokens. |
| `POST /revoke` | RFC 7009-style revocation for STS-issued access tokens. |
| `GET /livez` | Process liveness. |
| `GET /readyz` | Runtime readiness, including configured state backends. |
| `GET /openapi.json` | Curated OpenAPI contract. |
| `GET /metrics` | Optional metrics when `STS_ENABLE_METRICS=true`. |

Adjacent ownership:

| Component | Owns |
| --- | --- |
| Gateway | Edge authentication, route policy, MCP protected-resource metadata and challenges, downstream request shaping. |
| Mint STS | RFC 8693 token exchange, token validation gates, signing, JWKS, metadata, introspection, revocation, replay state, and DPoP token-endpoint proof handling. |
| Resource server | Business authorization and validation of the scoped STS token issuer, audience, scope, `sub`, optional `act`, and optional sender constraint. |

## Token Claims

| Claim | Behavior |
| --- | --- |
| `iss` | The configured STS issuer. Must match metadata issuer. |
| `sub` | Preserved from the validated subject token. |
| `aud` | The resolved downstream audience/resource from target policy. |
| `scope` | Downscoped request scope. Mint STS emits `scope`, not `scp`. |
| `act` | Present for delegation; `act.sub` names the actor. |
| `client_id` | Authenticated caller/client for the token endpoint request. |
| `cnf.jkt` | Present only for DPoP-bound minted tokens. |
| `exp`, `iat`, `jti` | Bounded issued-token lifetime and replay identifier. |

## Operator CLI

```bash
mint-sts-cli smoke
mint-sts-cli smoke --allow-network
mint-sts-cli jwks inspect --file public_jwks.json
mint-sts-cli key inspect --file public_jwk.json
mint-sts-cli key rotate --dry-run \
  --key-file secrets/obo_sts_private_key.json \
  --extra-jwks-file secrets/obo_sts_retiring_jwks.json
mint-sts-cli dpop key generate \
  --out secrets/dpop_holder_private_jwk.json
mint-sts-cli exchange \
  --sts-url http://127.0.0.1:8888/tenant1 \
  --subject-token-file user_access_token.txt \
  --actor-token-file gateway.jwt \
  --audience api://orders \
  --scope orders.read \
  --dpop-key-file secrets/dpop_holder_private_jwk.json \
  --jwks-url http://127.0.0.1:8888/tenant1/jwks
```

`smoke` is offline by default and requires mounted JWKS files unless
`--allow-network` is explicit. Inspection commands print public metadata only
and reject private or symmetric JWK input. `exchange` redacts submitted tokens,
assertions, DPoP proofs, raw `jti` values, holder-key thumbprints, and minted
access tokens unless token printing is explicitly requested.

## Validation

Use the secure audit loop during normal development:

```bash
python3 scripts/security_audit_loop.py
```

The loop runs formatting, Clippy, crate-boundary checks, RFC matrix checks,
Docker profile checks, duplicate-dependency review, production anti-pattern
scans, and supply-chain tool availability checks.

For release-candidate evidence:

```bash
python3 scripts/release_readiness_gate.py --mode local
```

Release mode requires external evidence that local tests cannot manufacture:

```bash
python3 scripts/release_readiness_gate.py --mode release \
  --terraform-plan-evidence ./evidence/terraform-plan.md \
  --kubernetes-e2e-evidence ./evidence/kubernetes-e2e.md \
  --real-tenant-evidence ./evidence/real-tenant-sts.md
```

Real-tenant evidence must use a real configured issuer, real authenticated
subject token, real STS `/token` call, and redacted outputs. Fixture tokens and
synthetic issuers are valid for deterministic tests only.

## Packages And Install Surfaces

| Surface | Status | Primary use |
| --- | --- | --- |
| Rust workspace | Supported for source development and review. | `cargo test --workspace`, crate-level API work, protocol tests. |
| `mint-sts-cli` archive | Supported local and hosted release artifact when the release workflow succeeds. | Operator/developer entry point for `serve`, `bootstrap-check`, `smoke`, inspection, rotation, and exchange helpers. |
| HTTP server | Supported through `mint-sts-cli serve` and Docker/local runtime configuration. | RFC 8693 `/token`, JWKS, metadata, introspection, revocation, health, metrics, and OpenAPI. |
| Docker/Kubernetes/Terraform | Reference deployment surface. | Local image builds and Kubernetes manifests/modules with explicit runtime config and secrets. |
| Python package | Local client SDK; PyPI/TestPyPI publication is not claimed yet. | Thin client SDK that calls the running Rust STS service over RFC 8693 HTTP. |

## Release Shape

Build a local CLI archive:

```bash
scripts/package_release.sh
shasum -a 256 -c dist/SHA256SUMS
for sbom in dist/mint-sts-cli-*.spdx.json; do python3 -m json.tool "$sbom" >/dev/null; done
tar -tzf dist/mint-sts-cli-*-*.tar.gz
```

Install from the local archive:

```bash
mkdir -p ~/.local/bin
tar -xzf dist/mint-sts-cli-*-*.tar.gz -C /tmp
install -m 0755 /tmp/mint-sts-cli-*-*/mint-sts-cli ~/.local/bin/mint-sts-cli
mint-sts-cli --help
```

Tagged release workflows publish hosted `mint-sts-cli` archives, SPDX SBOMs,
checksums, and GitHub artifact attestations when the workflow succeeds. GHCR,
Homebrew, `cargo-binstall`, crates.io, PyPI, and Windows installers are not
claimed for this phase.

Python support is a client SDK over the Rust STS service. The current local
package submits standards-shaped RFC 8693 requests to a running Mint STS
endpoint. Public PyPI/TestPyPI publication is a separate release decision.

## Security Boundaries

Mint STS should be integrated behind a gateway or trusted caller. The gateway
owns edge authentication, protected-resource metadata, route policy, and
resource-server request shaping. Mint STS owns the token exchange and validation
surface.

Do not forward broad user/IdP tokens to downstream resource servers when a
scoped STS token is expected. Downstream services should validate the scoped
token issuer, audience, signature, scope, preserved `sub`, and `act.sub` when
delegation is used.

Do not paste bearer tokens, subject tokens, actor assertions, client assertions,
private keys, Authorization headers, DPoP proofs, raw JWTs, or raw replay
identifiers into logs, tickets, issue comments, or public docs.

## Workspace Layout

| Crate | Responsibility |
| --- | --- |
| `sts-core` | Claim shapes, target policy, scope resolution, and core token-exchange types. |
| `sts-exchange` | Transport-neutral exchange planning and shared authorization gates. |
| `sts-config` | Environment/config parsing and startup policy resolution. |
| `sts-verify` | Issuer, trust-anchor, subject-token, actor-token, and client assertion validation. |
| `sts-dpop` | RFC 9449 DPoP proof validation and holder-key binding. |
| `sts-replay` | Replay and revocation state abstractions and backends. |
| `sts-jose` | JOSE/JWK/JWKS signing and verification providers. |
| `sts-http` | HTTP routes, wire errors, bootstrap, readiness, metrics, and runtime side effects. |
| `mint-sts-cli` | Server entrypoint, bootstrap checks, exchange client, key/JWKS inspection, and rotation helpers. |

The dependency direction is checked by `scripts/check_architecture_boundaries.py`.
Protocol policy stays outside transport glue where practical; `sts-http` should
remain a thin runtime adapter.

## Documentation Map

| Document | Purpose |
| --- | --- |
| [Documentation index](docs/README.md) | Current documentation tree and evidence rules. |
| [Current architecture](docs/architecture/current-architecture.md) | Runtime flow, crate boundaries, HTTP surface, deployment shape, and non-goals. |
| [OBO packet flows](docs/architecture/obo-packet-flows.md) | Detailed endpoint-level delegation and impersonation swimlanes. |
| [Product surface](docs/reference/product-surface.md) | Endpoint, claim, config, error, and non-goal inventory. |
| [Production runbook](docs/operations/production-runbook.md) | Startup checks, alerting, rotation, incidents, rollback, and evidence handling. |
| [Agentgateway integration](docs/operations/agentgateway-sts-integration.md) | Gateway-driven STS contract for MCP/resource-server deployments. |
| [Shared replay backend](docs/architecture/shared-replay-backend.md) | Replay/revocation state model for multi-replica operation. |
| [KMS/HSM signer SPI](docs/architecture/kms-hsm-signer-spi.md) | Future external signer provider boundary. |
| [Release security](docs/operations/release-security.md) | Archive checksums, SBOMs, attestations, and remaining release-trust work. |
| [Conformance](docs/conformance/README.md) | RFC matrix, curl pack, tester guide, and source RFC snapshots. |
| [Security policy](SECURITY.md) | Vulnerability reporting and supported versions. |
| [Contributing](CONTRIBUTING.md) | Issue-driven workflow, test expectations, and release-evidence rules. |

## License

Mint Secure Token Service (STS) is source-available under the
[Elastic License 2.0](LICENSE).

You may use, copy, modify, and self-host Mint Secure Token Service (STS). You
may not provide Mint Secure Token Service (STS) to third parties as a hosted or
managed service. See [LICENSE](LICENSE) for the full terms.

Copyright (c) 2026 Paul Volosen.

## Support And Security

Use GitHub issues for non-sensitive bugs, release-readiness gaps, and feature
work. Use GitHub private vulnerability reporting for suspected vulnerabilities:

https://github.com/paul007ex/mint-sts/security/advisories/new
