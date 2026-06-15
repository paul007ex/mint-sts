# RFC 8693 Audit — Tester Quick Start

**Goal:** Run real curl tests against Okta + QuMint STS, capture results in XLSX  
**Time:** ~30 minutes  
**Skill:** Bash + curl (no coding required)

---

## Setup (5 min)

### 1. Start STS
```bash
cd /Users/Shared/claude/BreachSAFE-Quantum-Platform/qumint-sts
cargo run --release
# Wait for "Listening on http://127.0.0.1:8080"
```

### 2. Export Okta Config
```bash
export OKTA_ISSUER="https://trial-5395738.okta.com/oauth2/aus13u46is3QfakEx698"
export OKTA_CLIENT_ID="0oa13u4kntv2ka1al698"
export OKTA_CLIENT_SECRET="ZBiWCq-h4fP6QxAOdQyWo4xAVHWZPKtmMQidBybUDzW7fQ_APNFUeot4dq86zXf3"
export OKTA_TOKEN_ENDPOINT="${OKTA_ISSUER}/v1/token"
export STS_ENDPOINT="http://localhost:8080/token"
```

### 3. Get Subject Token
```bash
# Fetch a token from Okta to use in all tests
SUBJECT_TOKEN=$(curl -s -X POST "$OKTA_TOKEN_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=${OKTA_CLIENT_ID}&client_secret=${OKTA_CLIENT_SECRET}&grant_type=client_credentials&scope=api://obo/.default" | jq -r '.access_token')

echo "Subject token: ${SUBJECT_TOKEN:0:50}..."
```

---

## Test 1: Subject Token Required (POSITIVE)

**What:** Valid subject_token → STS returns 200 + access_token  
**RFC:** RFC 8693 §2.1 lines 344-352  

```bash
curl -i -X POST "$STS_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token=${SUBJECT_TOKEN}&subject_token_type=urn:ietf:params:oauth:token-type:jwt"
```

**Fill in XLSX:**
- **Actual Status:** 200 (or whatever you see)
- **Actual Result:** [Copy the JSON response body here]

**Expected:** 200 OK + `"access_token": "..."` in response

---

## Test 2: Subject Token Required (NEGATIVE)

**What:** Missing subject_token → STS returns 400 invalid_request  
**RFC:** RFC 8693 §2.1 lines 344-352  

```bash
curl -i -X POST "$STS_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token_type=urn:ietf:params:oauth:token-type:jwt"
```

**Fill in XLSX:**
- **Actual Status:** 400 (or whatever you see)
- **Actual Result:** [Copy the JSON error body here]

**Expected:** 400 Bad Request + `"error": "invalid_request"` in response

---

## Test 3: Actor Token + Type Together (POSITIVE)

**What:** Both actor_token + actor_token_type present → 200  
**RFC:** RFC 8693 §2.1 lines 368-376  

```bash
# Get an actor token (can use same as subject_token for this test)
ACTOR_TOKEN=$SUBJECT_TOKEN

curl -i -X POST "$STS_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token=${SUBJECT_TOKEN}&subject_token_type=urn:ietf:params:oauth:token-type:jwt&actor_token=${ACTOR_TOKEN}&actor_token_type=urn:ietf:params:oauth:token-type:jwt"
```

**Fill in XLSX:**
- **Actual Status:** 200
- **Actual Result:** [Copy JSON]

**Expected:** 200 OK + delegation token (with `"act"` claim)

---

## Test 4: Actor Token Without Type (NEGATIVE)

**What:** Only actor_token, no actor_token_type → 400  
**RFC:** RFC 8693 §2.1 lines 368-376  

```bash
curl -i -X POST "$STS_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token=${SUBJECT_TOKEN}&subject_token_type=urn:ietf:params:oauth:token-type:jwt&actor_token=${ACTOR_TOKEN}"
```

**Fill in XLSX:**
- **Actual Status:** 400
- **Actual Result:** [Copy error JSON]

**Expected:** 400 Bad Request + "actor_token_type required"

---

## Copy Results to XLSX

1. **Open:** `RFC-8693-LIVE-AUDIT.xlsx`
2. **For each test:**
   - Find the yellow "Actual Status" cell
   - Paste the HTTP status (e.g., `200`, `400`)
   - Find the yellow "Actual Result" cell
   - Paste the response JSON
3. **Mark PASS/FAIL:**
   - If Actual = Expected → ✓ PASS
   - If Actual ≠ Expected → ✗ FAIL
4. **Update Versions (top of sheet):**
   - STS Version: (check `Cargo.toml` or `git log --oneline -1`)
   - Test Date: (today's date)

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `curl: (7) Failed to connect to localhost port 8080` | STS not running. Start it: `cargo run --release` |
| `error_code: invalid_request` on positive test | Check subject_token is valid. Get a fresh one from Okta. |
| `jq: command not found` | Install: `brew install jq` |
| Okta returns 401 | Check credentials in env vars. Verify client is active in Okta. |
| STS returns 500 | Check server logs. May be a code issue. File a bug. |

---

## What Success Looks Like

✅ **All 4 tests completed**  
✅ **Actual Status matches Expected** (200 for positive, 400 for negative)  
✅ **Response bodies are valid JSON** (not HTML error pages)  
✅ **Positive tests include access_token**  
✅ **Negative tests include error codes**  
✅ **XLSX yellow cells all filled**  
✅ **Versions documented at top**  

**Sign off:** Initial + date in XLSX, then send to auditor

---

## Quick Copy-Paste (All Tests)

```bash
# Setup
export OKTA_ISSUER="https://trial-5395738.okta.com/oauth2/aus13u46is3QfakEx698"
export OKTA_CLIENT_ID="0oa13u4kntv2ka1al698"
export OKTA_CLIENT_SECRET="ZBiWCq-h4fP6QxAOdQyWo4xAVHWZPKtmMQidBybUDzW7fQ_APNFUeot4dq86zXf3"
export OKTA_TOKEN_ENDPOINT="${OKTA_ISSUER}/v1/token"
export STS_ENDPOINT="http://localhost:8080/token"

# Get subject token
SUBJECT_TOKEN=$(curl -s -X POST "$OKTA_TOKEN_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=${OKTA_CLIENT_ID}&client_secret=${OKTA_CLIENT_SECRET}&grant_type=client_credentials&scope=api://obo/.default" | jq -r '.access_token')

# Test 1: Positive
echo "=== Test 1: Positive (subject_token required) ==="
curl -i -X POST "$STS_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token=${SUBJECT_TOKEN}&subject_token_type=urn:ietf:params:oauth:token-type:jwt"

# Test 2: Negative
echo -e "\n=== Test 2: Negative (missing subject_token) ==="
curl -i -X POST "$STS_ENDPOINT" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token_type=urn:ietf:params:oauth:token-type:jwt"
```

---

**Questions?** See `AUDIT-TEMPLATE-GUIDE.md`

**Ready?** Open the XLSX and start filling in results!
