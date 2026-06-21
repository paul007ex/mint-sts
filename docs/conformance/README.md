# RFC Conformance Audit — QuMint STS

This directory contains comprehensive RFC-first conformance documentation for the QuMint STS implementation.

## Files

### Executable Gates
- **`rfc8693-token-exchange-matrix.csv`** — Issue #311 token-exchange edge/error matrix.
  - Implemented rows must name a real Rust test and command.
  - Unsupported, out-of-scope, and external-evidence rows must carry rationale.
  - Guarded by `python3 scripts/check_rfc8693_matrix.py`, which is also wired into `python3 scripts/security_audit_loop.py`.

### Conformance Reports (XLSX)
- **`rfc-8693-9449-7523-conformance.xlsx`** — Master conformance matrix
  - 36+ RFC requirements mapped to code evidence
  - Each row shows: RFC section, requirement, **exact RFC party** (who must implement), scope (IN/OUT), status, file:line, test shape
  - Scope column: `IN` = QuMint STS must implement; `OUT` = Client or Resource Server (not audited)
  - **NEW:** Party column uses RFC 6749/8693/9449 exact normative language

### Definitions (Markdown)
- **`RFC-6749-PARTY-DEFINITIONS.md`** — Normative party roles from OAuth 2.0 and extensions
  - **Authorization Server (STS)** = QuMint STS = WE ARE THIS
  - **Client** = Agent/Gateway calling /token (caller)
  - **Resource Server (Relying Party)** = Your API endpoint
  - **Subject (Resource Owner)** = User (paulvo@example.com)
  - **Actor** = AI Agent / Gateway (RFC 8693 delegation)
  - Each party's normative responsibilities (MUST/SHOULD) from RFC text

### RFC Ledgers (Markdown — in Memory)
- **`rfc8693-conformance-ledger.md`** — 30 token-exchange requirements, 67% implemented
- **`rfc9449-conformance-ledger.md`** — 25 DPoP proof requirements, 88% implemented
- **`rfc7523-conformance-ledger.md`** — 25 JWT client auth requirements, 92% implemented

### RFC Source Files
- `rfc-sources/rfc8693.txt` — Token Exchange (62 KB)
- `rfc-sources/rfc9449.txt` — DPoP (90 KB)
- `rfc-sources/rfc7523.txt` — JWT Bearer Client Auth (26 KB)
- `rfc-sources/rfc8414.txt` — Authorization Server Metadata
- `rfc-sources/rfc8725.txt` — JWT Best Practices
- `rfc-sources/rfc9068.txt` — JWT Access Token Profile

## How to Use

### For Auditing
1. Open **`rfc-8693-9449-7523-conformance.xlsx`** in Numbers/Excel
2. Read **`RFC-6749-PARTY-DEFINITIONS.md`** to understand who is responsible for each requirement
3. Filter by:
   - `Status` = "Partial" or "Not Impl" (gaps)
   - `Scope` = "IN" (QuMint STS must do this)
4. Check code evidence (file:line) against actual source

### For Filing Bugs
1. Find the requirement row in the XLSX
2. Cite RFC section + requirement number
3. Include party name (RFC 6749/8693 formal name, not "us" or "them")
4. Link to this conformance report + row number
5. Example: "RFC 8693 §3 requirement #12: Authorization Server MUST validate actor_token issuer — see rfc-8693-9449-7523-conformance.xlsx row 12"

### For Docs/Training
1. **RFC-6749-PARTY-DEFINITIONS.md** is the source of truth for party roles
2. When documenting, use formal party names: "Authorization Server (STS)", "Client", "Resource Server (Relying Party)", etc.
3. Never write "we", "us", "them" in specs — use RFC-precise party names

## Key Findings

### Fully Implemented (Scope: IN)
- ✅ RFC 8693 §2.1–3: Token exchange request/response, subject token validation
- ✅ RFC 9449 §2.1–3.2: DPoP proof validation, cnf.jkt binding
- ✅ RFC 7523 §2–4: JWT assertion signature verification

### Gaps (Scope: IN, Status: Partial or Not Impl)
- ⚠️ **#138** — JWKS never refreshed on IdP key rotation (MEDIUM)
- ⚠️ **#140** — Error message enumeration oracle (HIGH)
- ⚠️ **#143** — DPoP iat allows future-dating (HIGH)
- ⚠️ **#137** — JTI replay store not durable (CRITICAL)

### Out of Scope (Scope: OUT)
- RFC 9449 §3.3: Resource server DPoP proof validation
- RFC 9449 §3.3: Resource server cnf.jkt binding verification
- Any client-side assertions or proof generation

## Conformance Summary

| RFC | STS Scope | Implemented | Partial | Not Impl | % |
|---|---|---|---|---|---|
| **8693** (Token Exchange) | 20 req | 14 | 5 | 1 | 70% |
| **9449** (DPoP) | 20 req | 16 | 3 | 1 | 80% |
| **7523** (JWT Client Auth) | 18 req | 16 | 2 | 0 | 89% |
| **TOTAL** | 58 req | 46 | 10 | 2 | 79% |

---

**Generated:** 2026-06-13  
**Auditor:** Claude (RFC-first, party-attributed audit)  
**Next Review:** After bug fixes for #138, #140
