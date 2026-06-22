# OBO Packet Flows

This document is the detailed architecture reference for the OBO packet-flow
architecture. It expands the compact README and current-architecture diagrams
into packet-level OAuth 2.0 Token Exchange flows for delegation and
impersonation.

The examples use placeholder issuers, audiences, subjects, clients, and key IDs.
Do not paste raw bearer tokens, subject tokens, actor assertions, client
assertions, private keys, Authorization headers, DPoP proofs, raw JWTs, raw
`jti`, or replay identifiers into this file.

Color legend:

| Color | Meaning |
| --- | --- |
| Blue | OAuth client/token-holder acquisition of an upstream subject token. |
| Yellow | Broad upstream issuer token and caller-supplied exchange credentials. |
| Red | Authorization Server trust material loaded into Mint STS state at bootstrap. |
| Light blue | Mint STS validation and policy work. |
| Green | Mint STS-issued scoped access token. |
| Purple | Resource-server validation and protected request. |
| Gray | Optional lifecycle calls such as introspection and revocation. |

## Contents

1. [Terminology](#terminology)
2. [Token Swap At A Glance](#token-swap-at-a-glance)
3. [Full E2E Ownership-Band Swimlanes](#full-e2e-ownership-band-swimlanes)
4. [Delegation Packet Flow](#delegation-packet-flow)
5. [Delegation Claim Shape](#delegation-claim-shape)
6. [Impersonation Packet Flow](#impersonation-packet-flow)
7. [Impersonation Claim Shape](#impersonation-claim-shape)
8. [DPoP Behavior](#dpop-behavior)
9. [Resource Server Checks](#resource-server-checks)
10. [Reject Paths](#reject-paths)

## Terminology

| Role | Mint STS example | Owns |
| --- | --- | --- |
| Resource Owner | Subject user | User authentication with the configured issuer. |
| Authorization Server | Okta, Entra ID, or another configured issuer | `/authorize`, issuer `/token`, issuer JWKS, upstream subject token issuance. |
| Browser / User Agent | Browser, native user agent, or system browser | Used only for upstream interactive login. |
| MCP Client / Agent App | MCP client, agent app, CLI, desktop app, or service initiating a tool/resource action | Holds or receives the upstream subject token and calls the gateway/relying party. |
| Agent Gateway / Relying Party | Gateway, actor, backend service, or trusted application | Owns subject-token custody for the exchange, calls Mint STS `POST /token`, and may authenticate with private-key JWT. |
| Security Token Service | Mint STS | RFC 8693 token exchange, signing, JWKS, replay, revocation, introspection, DPoP token-endpoint proof validation. |
| Resource Server | API or MCP backend | Validates the scoped STS token and authorizes business operations. |

The upstream subject token can come from an interactive browser login,
workload flow, or another configured issuer path. Browser / User Agent appears
only on the external interactive login leg. In an MCP deployment, the MCP
Client / Agent App initiates tool or resource activity, and the Agent Gateway /
Relying Party is the Mint STS caller. The Mint STS security boundary begins
when the relying party submits `POST /token`. Evidence/lab docs may use a local
Python process or harness lane; architecture diagrams keep test harnesses out
of the canonical path.

## Token Swap At A Glance

The core product operation is the token swap: a broad upstream subject token is
validated and exchanged for a narrow Mint STS access token. The upstream token
is an input credential. The green token is the artifact the resource server
should accept.

```mermaid
flowchart LR
    SubjectToken["Subject access token<br/>iss = configured issuer<br/>aud = api://obo<br/>scope = upstream app scopes"]
    ActorContext["Actor/client context<br/>actor_token for delegation<br/>client_assertion for client auth"]
    DPoP["DPoP proof<br/>optional by default<br/>required when target policy says so<br/>htm POST<br/>htu Mint STS /token<br/>fresh jti"]
    STS["Mint STS<br/>RFC 8693 POST /token<br/>validate, downscope, sign"]
    State["Replay/revocation state<br/>assertion replay<br/>DPoP proof replay<br/>token revocation fingerprints"]
    MintToken["Mint STS access token<br/>iss = Mint STS<br/>aud = downstream resource<br/>scope = narrowed<br/>sub preserved<br/>act.sub for delegation<br/>cnf.jkt when DPoP-bound"]
    Resource["Resource Server<br/>accepts scoped STS token"]

    SubjectToken --> STS
    ActorContext --> STS
    DPoP -. when present .-> STS
    STS --> State
    State --> STS
    STS --> MintToken
    MintToken --> Resource

    classDef upstream fill:#fef3c7,stroke:#a16207,color:#111827
    classDef mint fill:#dcfce7,stroke:#15803d,color:#052e16
    classDef service fill:#e0f2fe,stroke:#0369a1,color:#0c4a6e
    classDef resource fill:#f3e8ff,stroke:#7e22ce,color:#3b0764
    classDef state fill:#e5e7eb,stroke:#374151,color:#111827
    class SubjectToken,ActorContext,DPoP upstream
    class STS service
    class MintToken mint
    class Resource resource
    class State state
```

## Full E2E Ownership-Band Swimlanes

These diagrams are the canonical ownership-band view. They show the full
runtime path at endpoint level without making Mint STS own the upstream OAuth
login flow. The Authorization Server owns `/authorize`, issuer `/token`,
discovery, and issuer JWKS. Mint STS owns RFC 8693 `POST /token`, `GET /jwks`,
`POST /introspect`, and `POST /revoke`.

### 1. Subject Token Acquisition And RFC 8693 Exchange

```mermaid
sequenceDiagram
    autonumber
    actor RO as Resource Owner / subject user
    participant UA as Browser / user agent
    participant App as MCP client / agent app
    participant ASAuth as Authorization Server /authorize
    participant ASToken as Authorization Server /token
    participant ASKeys as Authorization Server /keys
    participant GW as Agent gateway / relying party
    participant STSToken as Mint STS POST /token
    participant STSState as Mint STS replay state
    participant STSSigner as Mint STS signer

    rect rgb(239, 246, 255)
    RO->>App: Start MCP tool or protected resource action
    App->>UA: Start or resume external issuer login when needed
    UA->>ASAuth: GET /authorize response_type=code, client_id, redirect_uri, scope, state, nonce, PKCE challenge
    ASAuth-->>UA: Authenticate user and return authorization code
    UA-->>App: Redirect/callback with code and state
    App->>ASToken: POST issuer /token grant_type=authorization_code and code_verifier
    ASToken-->>App: Subject access token with iss, sub, aud, scope, exp
    end

    rect rgb(254, 226, 226)
    STSToken->>ASKeys: Bootstrap load configured issuer JWKS or trust material
    ASKeys-->>STSToken: Public issuer signing keys cached in STS state
    end

    rect rgb(254, 243, 199)
    App->>GW: MCP/API request with upstream subject token
    GW->>GW: Select target audience/resource and requested scope
    GW->>GW: Prepare actor_token for delegation or client_assertion for impersonation
    GW->>GW: Prepare DPoP proof when sender-constrained issuance or target policy requires it
    GW->>STSToken: POST /token grant_type=urn:ietf:params:oauth:grant-type:token-exchange
    Note over GW,STSToken: subject_token, subject_token_type=access_token, audience/resource, scope
    alt Delegation
        GW->>STSToken: actor_token and actor_token_type=jwt
    else Impersonation
        GW->>STSToken: client_assertion and client_assertion_type=private_key_jwt
    end
    opt Sender-constrained request
        GW->>STSToken: DPoP header with proof JWT
    end
    end

    rect rgb(224, 242, 254)
    STSToken->>STSToken: Validate grant_type, token types, issuer, audience, exp, signature
    STSToken->>STSToken: Validate actor_token for delegation or require client_assertion for impersonation
    STSToken->>STSToken: Apply target, scope, may_act, signing, and common exchange gates
    STSToken->>STSToken: Resolve target policy including require_dpop
    alt Target requires DPoP and proof is missing
        STSToken-->>GW: invalid_dpop_proof, no access token
    else DPoP proof is malformed, mismatched, stale, duplicate, or replayed
        STSToken->>STSToken: Validate DPoP htm, htu, iat, jti, key, and signature
        STSToken->>STSState: Record DPoP proof replay key
        STSState-->>STSToken: Reject proof
        STSToken-->>GW: invalid_dpop_proof, no access token
    else Target permits Bearer or valid DPoP proof is present
        STSToken->>STSState: Record actor/client assertion replay key
        STSState-->>STSToken: First use accepted or replay rejected
        opt Valid DPoP proof present
            STSToken->>STSToken: Validate DPoP htm, htu, iat, jti, key, and signature
            STSToken->>STSState: Record DPoP proof replay key
            STSState-->>STSToken: First proof use accepted
        end
        STSToken->>STSSigner: Sign scoped Mint STS access token
    end
    end

    rect rgb(220, 252, 231)
    alt Delegation output
        STSToken-->>GW: access_token token_type Bearer or DPoP, sub preserved, act.sub actor, aud target, scope narrowed, cnf.jkt when DPoP-bound
    else Impersonation output
        STSToken-->>GW: access_token token_type Bearer or DPoP, sub selected by policy, no act, aud target, scope narrowed, cnf.jkt when DPoP-bound
    end
    Note over GW,STSToken: Broad upstream subject token is not forwarded downstream
    end
```

### 2. Resource Server Validation And Protected Request

```mermaid
sequenceDiagram
    autonumber
    participant GW as Agent gateway / relying party
    participant STSJWKS as Mint STS GET /jwks
    participant Introspect as Mint STS POST /introspect
    participant RS as Resource server / API or MCP backend
    participant RSAuthz as Resource server authorization policy

    rect rgb(220, 252, 231)
    GW->>RS: Protected request with Authorization: Bearer or DPoP scoped Mint STS token
    Note over GW,RS: Token has iss=Mint STS, aud=resource target, narrowed scope, sub, act.sub for delegation, cnf.jkt when DPoP-bound
    end

    rect rgb(243, 232, 255)
    alt Local JWT validation
        RS->>STSJWKS: GET /jwks when STS signing keys are not cached or key id rotates
        STSJWKS-->>RS: Public Mint STS signing keys
        RS->>RS: Validate JWS signature, kid, iss, aud, exp, iat, scope, and token type
    else Online validation
        RS->>Introspect: POST /introspect with STS token and client_assertion
        Introspect-->>RS: active true plus non-secret token metadata
        RS->>RS: Enforce issuer, audience, scope, subject, actor, and active status
    end
    alt Delegation token
        RS->>RS: Require expected act.sub actor and preserve user sub for authorization
    else Impersonation token
        RS->>RS: Require no act claim when endpoint expects impersonation profile
    end
    opt token_type is DPoP or token has cnf.jkt
        RS->>RS: Validate resource-request DPoP proof and match thumbprint to cnf.jkt
    end
    RS->>RSAuthz: Authorize operation from sub, act, aud, scope, and resource policy
    RSAuthz-->>RS: Permit or deny
    RS-->>GW: Protected response or authorization error
    end
```

### 3. Online Lifecycle: Introspection And Revocation

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Gateway or resource server client
    participant Introspect as Mint STS POST /introspect
    participant Revoke as Mint STS POST /revoke
    participant State as Replay and revocation state

    rect rgb(229, 231, 235)
    Caller->>Caller: Build private_key_jwt client_assertion for Mint STS lifecycle endpoint
    Caller->>Introspect: POST /introspect with token and client_assertion
    Introspect->>Introspect: Authenticate client assertion and validate assertion replay
    Introspect->>State: Check bounded revocation fingerprint for submitted STS token
    State-->>Introspect: active unless revoked, expired, malformed, or unauthorized
    Introspect-->>Caller: active true or false plus non-secret token metadata
    end

    rect rgb(229, 231, 235)
    Caller->>Caller: Build fresh private_key_jwt client_assertion for revocation
    Caller->>Revoke: POST /revoke with STS-issued token and client_assertion
    Revoke->>Revoke: Authenticate client assertion and validate assertion replay
    Revoke->>State: Store bounded revocation fingerprint until token expiry
    State-->>Revoke: Revocation recorded
    Revoke-->>Caller: 200 OK
    end

    rect rgb(229, 231, 235)
    Caller->>Introspect: POST /introspect again with fresh client_assertion
    Introspect->>State: Check bounded revocation fingerprint
    State-->>Introspect: Revoked token is inactive
    Introspect-->>Caller: active false
    end
```

## Delegation Packet Flow

Delegation preserves the user as `sub` and records the actor in `act.sub`.

```mermaid
sequenceDiagram
    autonumber
    actor RO as Resource Owner
    participant Browser as Browser / user agent
    participant MCP as MCP Client / agent app
    participant AS as Authorization Server / configured issuer
    participant RP as Agent Gateway / relying party
    participant STS as Mint STS /token
    participant STSJWKS as Mint STS /jwks
    participant State as Replay and revocation state
    participant RS as Resource Server API or MCP backend

    rect rgb(239, 246, 255)
    RO->>MCP: Start MCP tool or protected resource action
    MCP->>Browser: Launch or resume upstream login when needed
    Browser->>AS: External auth flow, for example GET /authorize with PKCE
    AS-->>Browser: Authorization code bound to redirect_uri and code_challenge
    Browser-->>MCP: Authorization result delivered to client app
    MCP->>AS: POST issuer /token with authorization_code and code_verifier
    AS-->>MCP: Subject access token for upstream audience
    end
    rect rgb(254, 243, 199)
    MCP->>RP: MCP/API request carrying upstream subject token
    RP->>STS: POST /token grant_type token-exchange
    Note over RP,STS: subject_token, subject_token_type access_token, actor_token, actor_token_type jwt, audience or resource, scope
    RP->>STS: Optional client_assertion for OAuth client authentication
    RP->>STS: DPoP proof when sender-constrained issuance or target policy requires it
    end
    rect rgb(254, 226, 226)
    STS->>AS: Load configured issuer JWKS/trust material at bootstrap
    AS-->>STS: Public issuer signing keys
    end
    rect rgb(224, 242, 254)
    STS->>STS: Validate subject signature, issuer, audience, expiry, token type
    STS->>STS: Validate actor assertion and subject-token binding when configured
    STS->>STS: Apply target, scope, actor/client, and may_act policy
    STS->>STS: Resolve target policy including require_dpop
    alt Target requires DPoP and proof is missing or invalid
        STS-->>RP: invalid_dpop_proof, no access token
    else Target permits Bearer or valid DPoP proof is present
        STS->>State: Record actor assertion replay key and optional client assertion replay key
        State-->>STS: First use accepted or replay rejected
        opt Valid DPoP proof present
            STS->>State: Record DPoP proof replay key
            State-->>STS: First proof use accepted or replay rejected
        end
    end
    end
    rect rgb(220, 252, 231)
    Note over STS,RP: Token swap complete: broad issuer token is not forwarded
    STS-->>RP: STS access token with token_type Bearer or DPoP, sub preserved, act.sub actor, aud target, scope narrowed, optional cnf.jkt
    end
    rect rgb(243, 232, 255)
    RP->>STSJWKS: GET /jwks when caller or backend needs public STS keys
    STSJWKS-->>RP: Public STS signing keys
    RP->>RS: API or MCP request with scoped STS access token
    RS->>STSJWKS: GET /jwks to obtain Mint STS public keys
    STSJWKS-->>RS: Public STS signing keys
    RS->>RS: Validate iss Mint STS, signature, aud, scope, sub, act.sub, exp
    RS->>RS: If token is DPoP-bound, validate request proof and cnf.jkt match
    RS-->>RP: Protected response
    end
    rect rgb(229, 231, 235)
    RP->>STS: Optional POST /introspect with STS-issued token and client_assertion
    STS->>State: Record introspection client assertion replay key
    STS->>State: Check bounded revocation fingerprint
    STS-->>RP: active true or false plus non-secret metadata
    RP->>STS: Optional POST /revoke with STS-issued token and client_assertion
    STS->>State: Record revocation client assertion replay key
    STS->>State: Store bounded revocation fingerprint until token expiry
    end
```

## Delegation Claim Shape

Incoming subject-token claims are issuer-owned. Mint STS validates the subject
token and does not forward the broad upstream token to the resource server.

```json
{
  "iss": "https://issuer.example.com/oauth2/default",
  "sub": "00u-example-user",
  "aud": "api://obo",
  "scp": ["openid", "profile", "email"],
  "cid": "upstream-client",
  "exp": 1893456000
}
```

The delegation output is scoped for the downstream resource and includes
`act.sub`. `client_id` is the authenticated client subject when private-key JWT
client authentication is used; otherwise delegation-only exchanges fall back to
the actor subject.

```json
{
  "iss": "https://sts.example.com",
  "sub": "00u-example-user",
  "aud": "api://chat-mcp",
  "scope": "chat.read",
  "act": {
    "sub": "chat-mcp"
  },
  "client_id": "chat-mcp",
  "exp": 1893456300
}
```

If the request includes a valid DPoP header, the output is sender-constrained:

```json
{
  "token_type": "DPoP",
  "cnf": {
    "jkt": "base64url-jwk-thumbprint"
  }
}
```

Without a `DPoP` header, the response is `token_type=Bearer` and the minted
token omits `cnf`.

## Impersonation Packet Flow

Impersonation is an explicit policy path. The caller authenticates as an OAuth
client with `client_assertion`, no `actor_token` is accepted, and the minted
token omits `act`.

```mermaid
sequenceDiagram
    autonumber
    actor RO as Resource Owner
    participant Browser as Browser / user agent
    participant MCP as MCP Client / agent app
    participant AS as Authorization Server / configured issuer
    participant Client as Agent Gateway / authenticated relying party
    participant STS as Mint STS /token
    participant State as Replay and revocation state
    participant STSJWKS as Mint STS /jwks
    participant RS as Resource Server API or MCP backend

    rect rgb(239, 246, 255)
    RO->>MCP: Start action that permits impersonation
    MCP->>Browser: Launch or resume upstream login when needed
    Browser->>AS: External auth flow, for example GET /authorize with PKCE
    AS-->>Browser: Authorization code
    Browser-->>MCP: Authorization result delivered to client app
    MCP->>AS: POST issuer /token with authorization_code and code_verifier
    AS-->>MCP: Subject access token
    end
    rect rgb(254, 243, 199)
    MCP->>Client: Request to authenticated relying party with subject token
    Client->>STS: POST /token grant_type token-exchange
    Note over Client,STS: subject_token, subject_token_type access_token, audience or resource, scope, client_assertion
    Client->>STS: DPoP proof when sender-constrained issuance or target policy requires it
    end
    rect rgb(254, 226, 226)
    STS->>AS: Load configured issuer JWKS/trust material at bootstrap
    AS-->>STS: Public issuer signing keys
    end
    rect rgb(224, 242, 254)
    STS->>STS: Reject request if actor_token is present
    STS->>STS: Validate subject signature, issuer, audience, expiry, token type
    STS->>STS: Validate private-key JWT client_assertion
    STS->>STS: Apply impersonation policy for client, target, and subject
    STS->>STS: Apply common target, scope, signing, and replay gates
    STS->>STS: Resolve target policy including require_dpop
    alt Target requires DPoP and proof is missing or invalid
        STS-->>Client: invalid_dpop_proof, no access token
    else Target permits Bearer or valid DPoP proof is present
        STS->>State: Record client assertion replay key
        State-->>STS: First use accepted or replay rejected
        opt Valid DPoP proof present
            STS->>State: Record DPoP proof replay key
            State-->>STS: First proof use accepted or replay rejected
        end
    end
    end
    rect rgb(220, 252, 231)
    Note over STS,Client: Token swap complete: scoped Mint STS token has no act claim
    STS-->>Client: STS access token with token_type Bearer or DPoP, sub selected by policy, aud target, scope narrowed, no act, optional cnf.jkt
    end
    rect rgb(243, 232, 255)
    Client->>RS: API or MCP request with scoped STS access token
    RS->>STSJWKS: GET /jwks to obtain Mint STS public keys
    STSJWKS-->>RS: Public STS signing keys
    RS->>RS: Validate iss Mint STS, signature, aud, scope, sub, exp, and no act requirement
    RS->>RS: If token is DPoP-bound, validate request proof and cnf.jkt match
    RS-->>Client: Protected response
    end
```

## Impersonation Claim Shape

The subject token is still validated as an upstream issuer token:

```json
{
  "iss": "https://issuer.example.com/oauth2/default",
  "sub": "00u-example-user",
  "aud": "api://obo",
  "scp": ["openid", "profile", "email"],
  "cid": "upstream-client"
}
```

The impersonation output is scoped and omits `act` because the caller is acting
as the subject under explicit impersonation policy:

```json
{
  "iss": "https://sts.example.com",
  "sub": "00u-example-user",
  "aud": "api://chat-mcp",
  "scope": "chat.read",
  "client_id": "chat-mcp"
}
```

## DPoP Behavior

DPoP is token-endpoint proof handling inside the same STS service. The token
endpoint accepts the supported RFC 9449 proof profile:

| Request shape | Mint STS behavior |
| --- | --- |
| No `DPoP` header | Mint Bearer response; minted token omits `cnf`. |
| One valid `DPoP` header | Mint DPoP response; minted token includes `cnf.jkt`. |
| Duplicate `DPoP` headers | Reject with `invalid_dpop_proof`. |
| Malformed proof | Reject with `invalid_dpop_proof`. |
| Wrong `htm` or `htu` | Reject with `invalid_dpop_proof`. |
| Replayed holder-key plus `jti` | Reject with `invalid_dpop_proof`. |

Both delegation and impersonation can mint DPoP-bound access tokens. Resource
servers that accept DPoP-bound tokens must validate the presented proof on the
resource request and match its public-key thumbprint to the minted token's
`cnf.jkt`.

Current runtime behavior is request-selected unless target policy requires DPoP:
no `DPoP` header returns a Bearer token by default, a valid `DPoP` header
returns a DPoP-bound token, and `require_dpop=true` rejects requests that omit
the proof for that target audience/resource.

## Resource Server Checks

Resource servers should reject broad upstream issuer tokens on paths that expect
Mint STS tokens. For scoped Mint STS tokens, validate:

1. `iss` is the configured Mint STS issuer.
2. JWS signature verifies against Mint STS `/jwks`.
3. `aud` matches the resource-server audience.
4. `scope` authorizes the operation.
5. `sub` is present and acceptable for the operation.
6. Delegation paths require `act.sub`; impersonation paths require no `act`.
7. `exp` and `iat` are within accepted time bounds; validate `nbf` if a future token profile adds it.
8. DPoP-bound tokens require request-proof validation and `cnf.jkt` matching.
9. Optional introspection returns `active=true` when online validation is used.

## Reject Paths

| Failure | Expected behavior |
| --- | --- |
| Missing `subject_token` | OAuth error; no access token issued. |
| Wrong `subject_token_type` | OAuth error; no access token issued. |
| Subject issuer, audience, signature, or expiry invalid | OAuth error; no access token issued. |
| Delegation request missing `actor_token` | OAuth error; no access token issued. |
| Impersonation request includes `actor_token` | OAuth error; no access token issued. |
| Client assertion required but missing or invalid | `invalid_client`; no access token issued. |
| Unknown target audience/resource | `invalid_target`; no access token issued. |
| Scope not allowed by target policy | `invalid_scope`; no access token issued. |
| Actor/client assertion replay | Fail closed; no access token issued. |
| DPoP proof replay or mismatch | `invalid_dpop_proof`; no access token issued. |
