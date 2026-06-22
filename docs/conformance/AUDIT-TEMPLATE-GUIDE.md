# RFC 8693 Live Audit Template — User Guide

**Purpose:** Document real test results against RFC 8693 requirements.
**Status:** Guidance for evidence files and audit notes.

---

## What This Is

An audit evidence workflow where a tester can:

1. Run Rust tests, curl commands, or real-tenant flows.
2. Capture redacted status codes, response bodies, and decoded non-secret claims.
3. Map the result back to `rfc8693-token-exchange-matrix.csv`.
4. Record the git SHA, command, environment class, and PASS/FAIL result.

This proves to reviewers what was tested, with which commit, and against which
RFC profile row.

---

## Structure

### Metadata Section
- **Date Audited:** When the test was run
- **RFC Version:** RFC 8693 (January 2020) — the spec being tested
- **STS Version:** Mint Secure Token Service (STS) v0.1.0 (or current)
- **Tenant or Fixture Class:** real tenant, local fixture, or deterministic Rust test
- **Test Status:** pass, fail, skipped, or blocked

### Per-Requirement (Example: Requirement #1)

#### RFC Citation
```
RFC Section: RFC 8693 §2.1 (lines 344-352)
Party: Authorization Server (STS)
Code Evidence: docs/conformance/rfc8693-token-exchange-matrix.csv row TE-005
Test Evidence: cargo test -p sts-http --test http_contract contract_delegation_token_matches_rust_contract_wire_shape
Status: Implemented for Mint STS's supported access-token exchange profile
RFC Text: "subject_token -- REQUIRED. A security token that represents..."
```

#### ✓ POSITIVE TEST (Green Section)
```
Description: Valid subject_token from trusted issuer
Curl Command: curl -i -X POST http://localhost:8888/token ...
Expected: 200 OK, access_token returned

Actual Status: [200]
Actual Result: {"access_token":"<redacted>","token_type":"Bearer",...}
```

#### ✗ NEGATIVE TEST (Red Section)
```
Description: Missing subject_token parameter
Curl Command: curl -i -X POST http://localhost:8888/token ...
Expected: 400 invalid_request

Actual Status: [400]
Actual Result: {"error": "invalid_request", "error_description": "subject_token is REQUIRED"}
```

#### Versions Tested
```
RFC 8693: RFC 8693 (January 2020, RFC Editor)
Mint Secure Token Service (STS): v0.1.0 (commit: abc123def456)
Okta: API v1 (trial tenant)
Test Date: 2026-06-13 15:30 UTC
```

---

## How to Use This

### For a Tester

1. **Set up environment:**
   ```bash
   export OKTA_ISSUER="<OKTA_ISSUER>"
   export OKTA_CLIENT_ID="<OKTA_CLIENT_ID>"
   export OKTA_CLIENT_SECRET="<OKTA_CLIENT_SECRET>"
   export STS_ENDPOINT="http://localhost:8888/token"
   ```

2. **Start STS:**

   With an installed CLI:

   ```bash
   mint-sts-cli serve
   ```

   From a source checkout:

   ```bash
   cd "$(git rev-parse --show-toplevel)"
   cargo run -p mint-sts-cli -- serve
   ```

3. **For each matrix row or evidence item:**
   - Copy the **Curl Command**
   - Paste into terminal.
   - Capture the **HTTP status**.
   - Capture the **redacted response body**.
   - Record the matching matrix row and PASS/FAIL result.

4. **Mark PASS/FAIL:**
   - If Actual matches Expected → ✓ PASS
   - If Actual does NOT match Expected → ✗ FAIL

5. **Update Versions:**
   - Set actual STS commit hash
   - Set test date/time
   - Save the evidence file.

### For an Auditor

1. **Read the RFC Text column** — verify it matches RFC 8693 source
2. **Check Code Evidence** — file:line must be correct
3. **Verify Curl Commands** — are they actually testing the requirement?
4. **Review Actual Results** — do they prove conformance?
5. **Sign off** — if everything checks out, approve the evidence file or issue comment.

---

## Example: Requirement #1 - Subject Token Required

### Positive Test
**What it tests:** STS accepts valid subject_token  
**Curl:**
```bash
curl -i -X POST http://localhost:8888/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token@$SUBJECT_TOKEN_FILE" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "requested_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "audience=$TARGET_AUDIENCE" \
  --data-urlencode "scope=$REQUESTED_SCOPE" \
  --data-urlencode "actor_token@$ACTOR_TOKEN_FILE" \
  --data-urlencode "actor_token_type=urn:ietf:params:oauth:token-type:jwt"
```

**Expected Response:**
```
HTTP/1.1 200 OK
Content-Type: application/json

{
  "access_token": "<redacted>",
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
  "token_type": "Bearer",
  "expires_in": 300,
  "scope": "orders.read"
}
```

**Fill in:**
- Actual Status: `200`
- Actual Result: redacted JSON response plus decoded non-secret claims

### Negative Test
**What it tests:** STS rejects missing subject_token  
**Curl:**
```bash
curl -i -X POST http://localhost:8888/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:access_token" \
  --data-urlencode "audience=$TARGET_AUDIENCE" \
  --data-urlencode "scope=$REQUESTED_SCOPE"
```

**Expected Response:**
```
HTTP/1.1 400 Bad Request
Content-Type: application/json

{
  "error": "invalid_request",
  "error_description": "subject_token and subject_token_type are required"
}
```

**Fill in:**
- Actual Status: `400`
- Actual Result: redacted JSON error

---

## Quality Checklist

Before submitting audit evidence to a reviewer, verify:

- [ ] All curl commands executed successfully (check statuses)
- [ ] Positive tests return expected success (200 + token)
- [ ] Negative tests return expected errors (400 + error code)
- [ ] Version numbers filled in (RFC, STS commit, Okta, test date)
- [ ] Evidence file includes all required rows for the claim being made
- [ ] Actual Results match RFC expectations
- [ ] RFC citations are accurate (line numbers, section refs)
- [ ] Code file:line references are correct

---

## What This Proves

✅ **RFC 8693 Conformance:**
- STS validates each requirement per RFC spec
- Code evidence is linked (file:line)
- Curl tests demonstrate behavior
- Version numbers document what was tested

✅ **Auditor-Grade Evidence:**
- Real curl commands (not hypothetical)
- Real response data from the stated test environment
- RFC source citations (exact line numbers)
- Positive + negative test cases
- Reproducible (versions pinned)

---

## Next Steps

1. **Run the audit:** Tester executes all curl commands
2. **Fill results:** Paste actual HTTP statuses and response bodies
3. **Review:** Auditor verifies RFC citations and results
4. **Sign off:** Approve the redacted evidence file or issue comment
5. **Archive:** Attach redacted evidence to the release issue or approved evidence store

---

## Questions?

| Question | Answer |
|----------|--------|
| Where do I get subject_token? | From the configured issuer, such as Okta. Use a fresh access token whose issuer, audience, and signing algorithm match the STS runtime config. |
| What if STS is not running? | Start it with `mint-sts-cli serve`. Source checkout developers can use `cargo run -p mint-sts-cli -- serve`. |
| What if a test fails? | File an issue with the failure details + RFC section. Attach redacted evidence only. |
| Can I modify the curl commands? | Only if you document why (e.g., "Using different scopes to test boundary"). Keep RFC section intact. |
| What version of RFC 8693? | January 2020 (https://www.rfc-editor.org/rfc/rfc8693.txt). Download and compare if needed. |

---

**Template Version:** 1.0  
**Created:** 2026-06-13  
**For Use With:** `rfc8693-token-exchange-matrix.csv`, Rust test output, curl evidence, and release-readiness evidence files.
