# RFC 8693 Audit — Tester Quick Start

**Goal:** Run curl tests against Mint Secure Token Service (STS), capture redacted
results, and map them back to the RFC 8693 conformance matrix.
**Time:** ~30 minutes
**Skill:** Bash + curl

---

## Setup (5 min)

### 1. Start STS

Use the installed CLI when testing an archive or packaged binary:

```bash
mint-sts-cli serve
# Wait for "Listening on http://127.0.0.1:8888"
```

From a source checkout, use Cargo:

```bash
cd "$(git rev-parse --show-toplevel)"
cargo run -p mint-sts-cli -- serve
# Wait for "Listening on http://127.0.0.1:8888"
```

### 2. Export Okta Config
```bash
export OKTA_ISSUER="<OKTA_ISSUER>"
export OKTA_CLIENT_ID="<OKTA_CLIENT_ID>"
export OKTA_CLIENT_SECRET="<OKTA_CLIENT_SECRET>"
export OKTA_TOKEN_ENDPOINT="${OKTA_ISSUER}/v1/token"
export STS_ENDPOINT="http://localhost:8888/token"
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

**Record evidence:**
- **Actual Status:** 200 (or whatever you see)
- **Actual Result:** redacted JSON response body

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

**Record evidence:**
- **Actual Status:** 400 (or whatever you see)
- **Actual Result:** redacted JSON error body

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

**Record evidence:**
- **Actual Status:** 200
- **Actual Result:** redacted JSON response body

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

**Record evidence:**
- **Actual Status:** 400
- **Actual Result:** redacted JSON error body

**Expected:** 400 Bad Request + "actor_token_type required"

---

## Record Results

Create an evidence file under your local `evidence/` directory. Do not commit
real tenant secrets or raw tokens.

For each test record:

- git commit SHA
- command name or matrix row
- HTTP status
- redacted JSON body
- decoded non-secret claims when a token is minted
- PASS/FAIL and reason

For release evidence, pass the redacted evidence file to:

```bash
python3 scripts/release_readiness_gate.py --mode release \
  --real-tenant-evidence ./evidence/real-tenant-sts.md
```

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| `curl: (7) Failed to connect to localhost port 8888` | STS not running. Start it with `mint-sts-cli serve`; source checkout developers can use `cargo run -p mint-sts-cli -- serve`. |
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
✅ **Evidence file contains commit SHA, commands, status codes, and redacted bodies**
✅ **No raw credentials, tokens, assertions, private keys, DPoP proofs, or raw `jti` values are present**

---

## Quick Copy-Paste (All Tests)

```bash
# Setup
export OKTA_ISSUER="<OKTA_ISSUER>"
export OKTA_CLIENT_ID="<OKTA_CLIENT_ID>"
export OKTA_CLIENT_SECRET="<OKTA_CLIENT_SECRET>"
export OKTA_TOKEN_ENDPOINT="${OKTA_ISSUER}/v1/token"
export STS_ENDPOINT="http://localhost:8888/token"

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

**Ready?** Start with the matrix, run the curl commands, and record redacted evidence.
