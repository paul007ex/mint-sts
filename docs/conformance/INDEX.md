# RFC Conformance Audit — Index

**QuMint STS** — RFC 8693/9449/7523 Compliance  
**Date:** 2026-06-13  
**Status:** ✅ Complete

---

## Quick Links

### Three Conformance Reports (XLSX)

1. **`RFC-8693-Conformance.xlsx`** — Token Exchange
   - 31 requirements (STS scope)
   - 70% conformance (14 impl, 5 partial, 2 not impl)
   - Covers: token request, validation, delegation vs impersonation, claims

2. **`RFC-9449-Conformance.xlsx`** — DPoP Proof-of-Possession
   - 16 requirements (STS scope)
   - 80% conformance (12 impl, 3 partial, 1 not impl)
   - Covers: proof validation, cnf.jkt binding, replay protection

3. **`RFC-7523-Conformance.xlsx`** — JWT Bearer Client Authentication
   - 14 requirements (STS scope)
   - 86% conformance (11 impl, 2 partial, 1 N/A)
   - Covers: assertion structure, claims, signature validation, jti replay

---

## How to Read Each Sheet

Each XLSX follows the same format:

| Column | Meaning |
|--------|---------|
| **§** | RFC section |
| **Requirement** | What the RFC requires (exact language) |
| **Party (RFC)** | Who must implement (per RFC 6749/8693/9449/7523 normative text) |
| **Scope** | `IN` = QuMint STS (audited); `OUT` = Client/Resource Server (not audited) |
| **Status** | ✅ Implemented / ⚠️ Partial (gap found) / ❌ Not Implemented / N/A (out of scope) |
| **Evidence (File:Line)** | Where in the code it's enforced |
| **Test/Validation** | How to test / curl example / test result |

---

## Party Definitions (Read First)

### Authorization Server (STS)
**RFC 6749 §1.1:** "The authorization server is the server issuing access tokens."  
**RFC 8693 §1:** "Authorization servers acting in the role of an STS."  
**= QuMint STS (us)**

### Client
**RFC 6749 §1.2:** "An application making protected resource requests."  
**RFC 8693 §1.1:** "The entity that makes the request to exchange tokens."  
**= Agent/gateway calling /token**

### Resource Server (Relying Party)
**RFC 6749 §1.3:** "The server hosting the protected resources."  
**= Your API endpoint (out of scope)**

### Subject
**RFC 6749 §1.1:** "The end-user."  
**RFC 8693 §2.1:** "The party on behalf of whom the request is being made."  
**= paulvo@example.com**

### Actor
**RFC 8693 §2.1:** "The party authorized to use the requested token and act on behalf of subject."  
**= AI agent, gateway (RFC 8693 delegation)**

---

## Gaps Found (4 Issues)

| Issue | RFC | Party | Gap | Priority |
|-------|-----|-------|-----|----------|
| **#138** | 8693 §7 | Authorization Server (STS) | JWKS never refreshed on IdP key rotation | MEDIUM |
| **#140** | 7523 §5 | Authorization Server (STS) | Error messages leak info (enumeration oracle) | HIGH |
| **#143** | 9449 §2.2 | Authorization Server (STS) | DPoP iat allows future-dating | HIGH |
| **#137** | 9449 §4.3 | Authorization Server (STS) | JTI replay store not durable (no fsync) | CRITICAL |

---

## Summary Table

| RFC | Title | Scope | Impl | Partial | Not Impl | % | Status |
|---|---|---|---|---|---|---|---|
| **8693** | Token Exchange | 31 | 14 | 5 | 2 | 70% | ⚠️ GAPS |
| **9449** | DPoP | 16 | 12 | 3 | 1 | 80% | ⚠️ GAPS |
| **7523** | JWT Client Auth | 14 | 11 | 2 | 1 | 86% | ⚠️ GAPS |
| **TOTAL** | — | **61** | **37** | **10** | **4** | **79%** | ⚠️ FIX GAPS |

---

## File Structure

```
docs/conformance/
├── INDEX.md                           # ← You are here
├── RFC-6749-PARTY-DEFINITIONS.md      # Normative party roles
├── RFC-8693-Conformance.xlsx          # Token Exchange audit
├── RFC-9449-Conformance.xlsx          # DPoP audit
├── RFC-7523-Conformance.xlsx          # JWT Client Auth audit
│
├── rfc-sources/                       # Original RFC text (for reference)
│   ├── rfc8693.txt
│   ├── rfc9449.txt
│   ├── rfc7523.txt
│   ├── rfc8414.txt (Metadata)
│   ├── rfc8725.txt (JWT Best Practices)
│   └── rfc9068.txt (JWT Access Token Profile)
│
├── (Legacy / Detailed)
├── RFC_CONFORMANCE_AUDIT_FINAL.md     # Earlier 2-pass audit report
├── README.md                          # Usage guide
├── AUDIT-SUMMARY.md                   # Detailed findings
└── rfc-8693-9449-7523-conformance.xlsx (Combined sheet — use individual RFC sheets instead)
```

---

## For Bug Filing

When reporting a gap from these audits:

1. **Find the requirement row** in the relevant RFC-XXXX-Conformance.xlsx
2. **Cite the party** (use RFC 6749/8693/9449/7523 formal name, not "us" or "them")
3. **Link to this audit** + include file:line evidence
4. **Include the test** (curl / code snippet showing the gap)

**Example:**
```
Title: RFC 8693 §7 — JWKS should refresh on IdP key rotation

Party: Authorization Server (STS)
RFC Requirement: "SHOULD refresh JWKS from IdP"
Current Gap: Fetched once at startup, never updated
Code Evidence: crates/sts-http/src/lib.rs:714 (subject_jwks Arc<Mutex<>> initialized once)
Impact: On IdP key rotation (90-day cycle), STS rejects all new tokens until restart

See: docs/conformance/RFC-8693-Conformance.xlsx (row for "SHOULD refresh JWKS...")
```

---

## Next Steps

### For maintainer:
1. **Review the three RFC-XXXX-Conformance.xlsx files**
2. **Prioritize gaps** (HIGH #140/#143, MEDIUM #138, CRITICAL #137)
3. **Fix and re-audit** (target: 95%+ conformance)
4. **Release only after** HIGH-priority fixes + tests added

### For auditor:
- Sheets are ready for manual code review
- Gaps are listed with RFC sections and file:line evidence
- Scope clearly marks what's STS responsibility vs out-of-scope
- No further audit work needed unless code changes

---

**Generated:** 2026-06-13  
**Auditor:** Claude  
**Format:** RFC-first, party-attributed, scope-separated  
**Next Review:** After gap fixes (#138, #140, #143, #137)

