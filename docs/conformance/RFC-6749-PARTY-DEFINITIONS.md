# RFC 6749 — OAuth 2.0 Authorization Framework: Party Definitions

**Purpose:** Define the exact normative party roles used in all OAuth/OIDC RFCs.  
**Source:** RFC 6749 §1.1–1.4, Section 1.2 (Roles)  
**Date:** May 2012 (normative, superseded by OAuth 2.1 but parties unchanged)

---

## Normative Party Definitions (RFC 6749 §1.2)

### 1. Resource Owner
**RFC 6749 §1.1:**
> "The resource owner is the user."

**Definition:**  
The end-user, human, or entity that **owns the protected resource** and can **grant access** to it.

**In OAuth 2.0 Token Exchange (RFC 8693):**
- Called the **"Subject"** (the party on behalf of whom the request is being made)
- Identity is in the `subject_token`
- Example: `paulvo@example.com`

**Claims in issued token:**
- `sub` claim = subject

**Mint Secure Token Service (STS) role:**
- **Validates** the subject_token against a trusted IdP
- **Includes** subject identity in the issued token as `sub` claim

---

### 2. Authorization Server
**RFC 6749 §1.1:**
> "The authorization server is the server issuing access tokens to the client after getting the resource owner's permission."

**Definition:**  
The server that **validates tokens**, **enforces policy**, and **issues new access tokens**.

**In OAuth 2.0 Token Exchange (RFC 8693 §1):**
- Explicitly: "authorization servers acting in the role of an STS"
- Hosts the `/token` endpoint
- Must authenticate the client
- Must validate the subject_token and actor_token
- Issues access_token

**Mint Secure Token Service (STS) role:**
- **WE ARE THIS**
- Validate incoming tokens
- Enforce delegation/scope policy
- Issue scoped, delegated tokens

**Normative responsibilities (MUST):**
- RFC 8693 §3: "In processing the request, the authorization server MUST perform the..."
  - Validate subject_token issuer, signature, expiration
  - Validate actor_token (if present)
  - Apply scope narrowing policy
  - Issue token with correct claims
- RFC 7523 §2+3: Verify client assertions (private_key_jwt)
- RFC 9449 §3.1: Validate DPoP proofs
- RFC 8414: Publish authorization server metadata (/.well-known/...)

---

### 3. Resource Server (Relying Party)
**RFC 6749 §1.1:**
> "The resource server is the server hosting the protected resources, capable of accepting and responding to protected resource requests using access tokens."

**Definition:**  
The downstream API that **consumes the issued token** and **validates it** before granting access.

**In OAuth context:**
- Also called the **"Relying Party"** (RFC 8725, RFC 9449)
- Typically an API, microservice, or backend resource
- Validates token signature, claims, expiration
- Enforces scope, audience, delegation semantics

**Example:**
- Your OIDC-protected endpoint
- A backend API that requires valid tokens

**Normative responsibilities (for STS-issued tokens):**
- RFC 7519 §7.2: Validate token signature against JWKS
- RFC 8725: Validate claims (exp, aud, iss, jti per RFC 8174)
- RFC 9449 §3.3: If token is DPoP-bound:
  - Validate DPoP proof in every request
  - Verify `cnf.jkt` claim matches proof key thumbprint
- RFC 8693 (implicit): Validate both `sub` and `act` claims for audit/delegation

**Mint Secure Token Service (STS) role:**
- **OUT OF SCOPE** for this audit
- We issue the token; your resource server validates it

---

### 4. Client
**RFC 6749 §1.2:**
> "The client is an application making protected resource requests on behalf of the resource owner with its authorization."

**Definition:**  
The application/service that **calls the authorization server** (makes STS requests) and uses the issued token to access protected resources.

**In OAuth 2.0 Token Exchange (RFC 8693 §1.1):**
- Explicitly: "The entity that makes the request to exchange tokens is considered the client"
- Makes HTTP POST to `/token` endpoint
- Provides subject_token and actor_token
- Receives access_token in response

**Example:**
- AI agent calling the STS
- Gateway/proxy making token-exchange requests
- Service-to-service authentication

**Normative responsibilities (what Client MUST do):**
- RFC 8693 §2.1: Provide subject_token (REQUIRED) + subject_token_type
- RFC 8693 §2.1: Provide actor_token + actor_token_type (if delegation)
- RFC 8693 §2.1: Provide audience or resource (OPTIONAL but recommended)
- RFC 7523 §2: If using JWT bearer auth, provide:
  - `client_assertion_type` = urn:ietf:params:oauth:client-assertion-type:jwt-bearer (exact)
  - `client_assertion` = signed JWT with iss, sub, aud, exp, jti claims
  - Assertion must be signed with client's private key
- RFC 9449 §2.1: If DPoP required, provide:
  - `DPoP` header with proof JWT (typ=dpop+jwt, signed, htm/htu/iat/jti/jwk present)
  - For every request, new proof with unique jti

**Mint Secure Token Service (STS) role:**
- **Validate** client authentication (assertion signature, jti replay)
- **Validate** that client_id (or assertion sub) is authorized to request tokens
- **Accept** the subject_token and actor_token the client provides
- **Return** access_token if all validations pass

---

### 5. Actor (RFC 8693 specific)
**RFC 8693 §2.1:**
> "actor_token represents the identity of the party to whom the access and/or other subject has delegated some of its rights."

**Definition:**  
The **delegated authority** — the service/agent to whom the subject has granted the right to act on their behalf.

**In delegated access (vs impersonation):**
- Distinct from the subject
- Must be explicitly authorized by subject or policy
- Example: AI agent, gateway, automation service

**Claims in issued token:**
- `act` claim = nested actor identity structure: `{sub: "actor-id"}`
- RFC 8693 §4.1: "The actor is someone to whom the subject has delegated authority"

**Mint Secure Token Service (STS) role:**
- **Validate** the actor_token against its issuer
- **Extract** actor identity (subject of actor_token)
- **Include** both `sub` (subject) and `act` (actor) in issued token
- **Audit** can trace: action was by (actor) on behalf of (subject)

---

## Party Attribution in Conformance Audit

Each RFC requirement maps to **exactly one party** (the party that must implement it):

| Party | RFC Sections | In Audit Scope? |
|---|---|---|
| **Authorization Server (Mint Secure Token Service (STS))** | 8693 §2.1–4, 7523 §2–5, 9449 §3.1–3.2 | ✅ YES — all requirements audited |
| **Client** | 8693 §2.1 (form params), 7523 §2 (assertion), 9449 §2.1 (proof) | ❌ NO — client obligations not audited |
| **Resource Server** | 9449 §3.3 (proof validation), 8725 §7 (token validation) | ❌ NO — out of scope |
| **Subject (Resource Owner)** | Implicit (owns subject_token) | ❌ NO — implicit |
| **Actor** | RFC 8693 §2.1 (actor_token) | ⚠️ PARTIAL — we validate it, but actor operations out of scope |

---

## How This Document is Used

1. **Conformance Matrix** — Each relevant requirement row includes the exact party name from this section
2. **Evidence Notes** — "Party (RFC Name)" should match one of the 5 definitions above
3. **Scope Filtering** — "IN" = Mint Secure Token Service (STS) must do this; "OUT" = client or resource server
4. **Issue Filing** — When filing a bug, cite the RFC requirement AND the party responsible

---

## Example: RFC 8693 §2.1 Subject Token Requirement

**Requirement Text:**
> "A security token that represents the identity of the party on behalf of whom the request is being made."

**RFC Breakdown:**
- **Party**: Client (makes the request)
- **Responsibility**: Client MUST provide subject_token in request
- **STS Responsibility**: Authorization Server MUST validate it
- **Scope in Audit**: 
  - Client obligation → OUT (not audited; client's responsibility)
  - STS validation → IN (audited; Mint Secure Token Service (STS) must validate)

**Conformance Row:**
```
RFC 8693 | 2.1 | client provides subject_token | Client | OUT | N/A | N/A | Client sends in /token request
RFC 8693 | 2.1 | STS validates subject_token | Authorization Server (STS) | IN | Implemented | crates/sts-verify/src/lib.rs:100-150 | curl ... bad_token → 400
```

---

## References

- **RFC 6749** — OAuth 2.0 Authorization Framework (May 2012)
- **RFC 8693** — OAuth 2.0 Token Exchange (January 2020)
- **RFC 7523** — JWT Bearer Client Authentication (May 2015)
- **RFC 9449** — DPoP (August 2023)
- **RFC 8725** — JWT Best Practices (February 2020)

---

**Last Updated:** 2026-06-13  
**Maintainer:** Paul Volosen  
**Usage:** Referenced by RFC conformance matrix rows and audit evidence notes
