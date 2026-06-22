#!/usr/bin/env bash
set -euo pipefail

# Real-tenant STS token-exchange evidence harness.
#
# This script is intentionally input-driven. It does not mint synthetic subject
# tokens, generate actor assertions, generate DPoP proofs, or print raw bearer
# tokens. Use it only against a running Mint STS configured for the same real
# issuer/trust anchors as the provided token files.

ACCESS_TOKEN_TYPE="urn:ietf:params:oauth:token-type:access_token"
JWT_TOKEN_TYPE="urn:ietf:params:oauth:token-type:jwt"
CLIENT_ASSERTION_TYPE="urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
TOKEN_EXCHANGE_GRANT_TYPE="urn:ietf:params:oauth:grant-type:token-exchange"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 2
  }
}

require_env() {
  local name="$1"
  if [[ -z "${!name:-}" ]]; then
    echo "missing required env: $name" >&2
    exit 2
  fi
}

require_file() {
  local name="$1"
  local path="${!name:-}"
  if [[ -z "$path" ]]; then
    echo "missing required env: $name" >&2
    exit 2
  fi
  if [[ ! -s "$path" ]]; then
    echo "required file is missing or empty: $name=$path" >&2
    exit 2
  fi
}

sha256_prefix() {
  python3 -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:16])'
}

url_without_trailing_slash() {
  python3 - "$1" <<'PY'
import sys

print(sys.argv[1].rstrip("/"))
PY
}

default_base_url() {
  python3 - "$1" <<'PY'
import sys
from urllib.parse import urlsplit, urlunsplit

parts = urlsplit(sys.argv[1])
path = parts.path
if path.endswith("/token"):
    path = path[:-6]
print(urlunsplit((parts.scheme, parts.netloc, path.rstrip("/"), "", "")))
PY
}

summarize_response() {
  local label="$1"
  local response_file="$2"
  python3 - "$label" "$response_file" <<'PY'
import base64
import hashlib
import json
import sys
from pathlib import Path

label = sys.argv[1]
body = json.loads(Path(sys.argv[2]).read_text())
token = body.get("access_token")
if not isinstance(token, str) or not token:
    raise SystemExit(f"{label}: missing access_token")

parts = token.split(".")
if len(parts) != 3:
    raise SystemExit(f"{label}: access_token is not a compact JWT")

def decode(segment: str) -> dict:
    segment += "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment.encode()))

header = decode(parts[0])
payload = decode(parts[1])
act = payload.get("act") if isinstance(payload.get("act"), dict) else {}
cnf = payload.get("cnf") if isinstance(payload.get("cnf"), dict) else {}
summary = {
    "label": label,
    "token_type": body.get("token_type"),
    "issued_token_type": body.get("issued_token_type"),
    "expires_in": body.get("expires_in"),
    "scope": body.get("scope"),
    "access_token_sha256_prefix": hashlib.sha256(token.encode()).hexdigest()[:16],
    "jwt_alg": header.get("alg"),
    "jwt_typ": header.get("typ"),
    "iss": payload.get("iss"),
    "aud": payload.get("aud"),
    "scope_claim": payload.get("scope"),
    "sub_sha256_prefix": hashlib.sha256(str(payload.get("sub", "")).encode()).hexdigest()[:16],
    "act_sub": act.get("sub"),
    "client_id": payload.get("client_id"),
    "cnf_jkt_present": isinstance(cnf.get("jkt"), str),
}
print(json.dumps(summary, sort_keys=True))
PY
}

extract_access_token() {
  python3 - "$1" <<'PY'
import json
import sys
from pathlib import Path

token = json.loads(Path(sys.argv[1]).read_text()).get("access_token")
if not isinstance(token, str) or not token:
    raise SystemExit("missing access_token")
sys.stdout.write(token)
PY
}

write_dpop_header_file() {
  local proof_file="$1"
  local header_file="$2"
  python3 - "$proof_file" "$header_file" <<'PY'
import sys
from pathlib import Path

proof = Path(sys.argv[1]).read_text(encoding="utf-8").strip()
if not proof:
    raise SystemExit("DPoP proof file is empty")
Path(sys.argv[2]).write_text(f"DPoP: {proof}\n", encoding="utf-8")
PY
  chmod 600 "$header_file"
}

normalize_compact_file() {
  local label="$1"
  local input_file="$2"
  local output_file="$3"
  python3 - "$label" "$input_file" "$output_file" <<'PY'
import sys
from pathlib import Path

label, input_file, output_file = sys.argv[1:4]
raw = Path(input_file).read_text(encoding="utf-8")
value = raw.strip()
if not value:
    raise SystemExit(f"{label}: input file is empty after trimming surrounding whitespace")
if any(ch.isspace() for ch in value):
    raise SystemExit(f"{label}: compact JWT/proof contains embedded whitespace")
Path(output_file).write_text(value, encoding="utf-8")
Path(output_file).chmod(0o600)
if raw != value:
    print(f"{label}_input_normalized=true")
PY
}

summarize_introspection() {
  local label="$1"
  local response_file="$2"
  python3 - "$label" "$response_file" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

label = sys.argv[1]
body = json.loads(Path(sys.argv[2]).read_text())
act = body.get("act") if isinstance(body.get("act"), dict) else {}
summary = {
    "label": label,
    "active": body.get("active"),
    "iss": body.get("iss"),
    "aud": body.get("aud"),
    "scope": body.get("scope"),
    "sub_sha256_prefix": hashlib.sha256(str(body.get("sub", "")).encode()).hexdigest()[:16]
    if body.get("sub") is not None
    else None,
    "act_sub": act.get("sub"),
    "client_id": body.get("client_id"),
    "cnf_jkt_present": isinstance((body.get("cnf") or {}).get("jkt"), str)
    if isinstance(body.get("cnf"), dict)
    else False,
}
print(json.dumps(summary, sort_keys=True))
PY
}

assert_introspection_active() {
  local label="$1"
  local response_file="$2"
  local expected="$3"
  python3 - "$label" "$response_file" "$expected" <<'PY'
import json
import sys
from pathlib import Path

label, response_file, expected_raw = sys.argv[1:4]
expected = expected_raw == "true"
body = json.loads(Path(response_file).read_text())
actual = body.get("active")
if actual is not expected:
    safe = {
        "active": actual,
        "iss": body.get("iss"),
        "aud": body.get("aud"),
        "scope": body.get("scope"),
        "client_id": body.get("client_id"),
        "act_sub": body.get("act", {}).get("sub") if isinstance(body.get("act"), dict) else None,
        "cnf_jkt_present": isinstance((body.get("cnf") or {}).get("jkt"), str)
        if isinstance(body.get("cnf"), dict)
        else False,
    }
    raise SystemExit(
        f"{label}: expected active={expected_raw}, got {json.dumps(safe, sort_keys=True)}"
    )
print(f"{label}_active={expected_raw}")
PY
}

check_get_json() {
  local label="$1"
  local url="$2"
  local response_file="$3"
  local status
  status="$(curl -sS -o "$response_file" -w "%{http_code}" "$url")"
  if [[ "$status" != "200" ]]; then
    echo "${label}_status=$status" >&2
    exit 1
  fi
  python3 - "$label" "$response_file" <<'PY'
import json
import sys
from pathlib import Path

label = sys.argv[1]
body = json.loads(Path(sys.argv[2]).read_text())
if label == "metadata":
    summary = {
        "issuer": body.get("issuer"),
        "token_endpoint": body.get("token_endpoint"),
        "introspection_endpoint": body.get("introspection_endpoint"),
        "revocation_endpoint": body.get("revocation_endpoint"),
        "dpop_algs": body.get("dpop_signing_alg_values_supported"),
    }
elif label == "jwks":
    keys = body.get("keys") if isinstance(body.get("keys"), list) else []
    summary = {"key_count": len(keys), "kids": [key.get("kid") for key in keys if isinstance(key, dict)]}
else:
    summary = {"keys": sorted(body.keys())}
print(f"{label}_status=200")
print(json.dumps(summary, sort_keys=True))
PY
}

check_get_status() {
  local label="$1"
  local url="$2"
  local status
  status="$(curl -sS -o /dev/null -w "%{http_code}" "$url")"
  if [[ "$status" != "200" ]]; then
    echo "${label}_status=$status" >&2
    exit 1
  fi
  echo "${label}_status=200"
}

curl_exchange() {
  local label="$1"
  local response_file="$2"
  shift 2
  local status
  status="$(
    curl -sS -o "$response_file" -w "%{http_code}" \
      -X POST "$MINT_STS_LIVE_TOKEN_ENDPOINT" \
      -H "Content-Type: application/x-www-form-urlencoded" \
      "$@"
  )"
  if [[ "$status" != "200" ]]; then
    echo "${label}_status=$status" >&2
    python3 - "$response_file" >&2 <<'PY'
import json
import sys
from pathlib import Path

try:
    body = json.loads(Path(sys.argv[1]).read_text())
except Exception:
    print("response_body=<non-json redacted>")
else:
    safe = {k: body.get(k) for k in ("error", "error_description") if k in body}
    print(json.dumps(safe, sort_keys=True))
PY
    exit 1
  fi
  echo "${label}_status=200"
}

curl_expect_oauth_error() {
  local label="$1"
  local expected_error="$2"
  local response_file="$3"
  shift 3
  local status
  status="$(
    curl -sS -o "$response_file" -w "%{http_code}" \
      -X POST "$MINT_STS_LIVE_TOKEN_ENDPOINT" \
      -H "Content-Type: application/x-www-form-urlencoded" \
      "$@"
  )"
  python3 - "$label" "$expected_error" "$status" "$response_file" <<'PY'
import json
import sys
from pathlib import Path

label, expected, status, path = sys.argv[1:5]
try:
    body = json.loads(Path(path).read_text())
except Exception as err:
    raise SystemExit(f"{label}: expected {expected}, got non-json status={status}: {err}")
actual = body.get("error")
if actual != expected:
    safe = {k: body.get(k) for k in ("error", "error_description") if k in body}
    raise SystemExit(f"{label}: expected {expected}, got status={status} body={json.dumps(safe, sort_keys=True)}")
print(f"{label}_status={status}")
print(json.dumps({"label": label, "error": actual}, sort_keys=True))
PY
}

post_lifecycle() {
  local label="$1"
  local endpoint="$2"
  local token_file="$3"
  local assertion_file="$4"
  local response_file="$5"
  local status
  status="$(
    curl -sS -o "$response_file" -w "%{http_code}" \
      -X POST "$endpoint" \
      -H "Content-Type: application/x-www-form-urlencoded" \
      --data-urlencode "token@$token_file" \
      --data-urlencode "client_assertion@$assertion_file" \
      --data-urlencode "client_assertion_type=$CLIENT_ASSERTION_TYPE"
  )"
  if [[ "$status" != "200" ]]; then
    echo "${label}_status=$status" >&2
    python3 - "$response_file" >&2 <<'PY'
import json
import sys
from pathlib import Path

try:
    body = json.loads(Path(sys.argv[1]).read_text())
except Exception:
    print("response_body=<non-json redacted>")
else:
    print(json.dumps({k: body.get(k) for k in ("error", "error_description") if k in body}, sort_keys=True))
PY
    exit 1
  fi
  echo "${label}_status=200"
}

build_exchange_args() {
  local actor_file="$1"
  local audience="$2"
  local client_assertion_file="${3:-}"
  exchange_args=(
    --data-urlencode "grant_type=$TOKEN_EXCHANGE_GRANT_TYPE"
    --data-urlencode "subject_token@$subject_token_file"
    --data-urlencode "subject_token_type=$subject_token_type"
    --data-urlencode "requested_token_type=$requested_token_type"
    --data-urlencode "audience=$audience"
    --data-urlencode "scope=$MINT_STS_LIVE_SCOPE"
    --data-urlencode "actor_token@$actor_file"
    --data-urlencode "actor_token_type=$actor_token_type"
  )
  if [[ -n "$client_assertion_file" ]]; then
    exchange_args+=(
      --data-urlencode "client_assertion@$client_assertion_file"
      --data-urlencode "client_assertion_type=$client_assertion_type"
    )
  fi
}

skip_or_fail() {
  local label="$1"
  local reason="$2"
  if [[ "${MINT_STS_LIVE_ALLOW_PARTIAL:-false}" == "true" ]]; then
    echo "${label}=skipped reason=${reason}"
  else
    echo "${label}=missing reason=${reason}" >&2
    echo "set MINT_STS_LIVE_ALLOW_PARTIAL=true only for local debugging; release evidence requires this path" >&2
    exit 2
  fi
}

run_self_test() {
  local test_dir
  test_dir="$(mktemp -d "${TMPDIR:-/tmp}/mint-sts-real-okta-self-test.XXXXXX")"
  trap 'rm -rf "$test_dir"' RETURN

  printf '  header.payload.signature\n\n' >"$test_dir/compact-with-newline.jwt"
  normalize_compact_file "self_test_compact" \
    "$test_dir/compact-with-newline.jwt" \
    "$test_dir/compact-normalized.jwt"
  if [[ "$(cat "$test_dir/compact-normalized.jwt")" != "header.payload.signature" ]]; then
    echo "self_test_result=fail reason=compact_normalization_failed" >&2
    return 1
  fi
  printf 'header.payload\n.signature\n' >"$test_dir/compact-embedded-newline.jwt"
  if normalize_compact_file "self_test_embedded" \
      "$test_dir/compact-embedded-newline.jwt" \
      "$test_dir/compact-embedded-normalized.jwt" >/dev/null 2>&1; then
    echo "self_test_result=fail reason=embedded_whitespace_was_accepted" >&2
    return 1
  fi

  printf '{"active":true,"iss":"https://sts.example","aud":"api://orders","scope":"orders.read","client_id":"chat-mcp","act":{"sub":"chat-mcp"}}\n' \
    >"$test_dir/active.json"
  printf '{"active":false}\n' >"$test_dir/inactive.json"

  assert_introspection_active "self_test_before_revoke" "$test_dir/active.json" "true"
  assert_introspection_active "self_test_after_revoke" "$test_dir/inactive.json" "false"

  if assert_introspection_active "self_test_must_fail_inactive_before_revoke" "$test_dir/inactive.json" "true" >/dev/null 2>&1; then
    echo "self_test_result=fail reason=inactive_before_revoke_was_accepted" >&2
    return 1
  fi
  if assert_introspection_active "self_test_must_fail_active_after_revoke" "$test_dir/active.json" "false" >/dev/null 2>&1; then
    echo "self_test_result=fail reason=active_after_revoke_was_accepted" >&2
    return 1
  fi

  echo "self_test_result=pass"
}

if [[ "${MINT_STS_LIVE_SELF_TEST:-false}" == "true" ]]; then
  need python3
  run_self_test
  exit 0
fi

need curl
need python3

require_env MINT_STS_LIVE_TOKEN_ENDPOINT
require_env MINT_STS_LIVE_AUDIENCE
require_env MINT_STS_LIVE_SCOPE
require_file MINT_STS_LIVE_SUBJECT_TOKEN_FILE
require_file MINT_STS_LIVE_ACTOR_TOKEN_FILE

subject_token_type="${MINT_STS_LIVE_SUBJECT_TOKEN_TYPE:-$ACCESS_TOKEN_TYPE}"
actor_token_type="${MINT_STS_LIVE_ACTOR_TOKEN_TYPE:-$JWT_TOKEN_TYPE}"
requested_token_type="${MINT_STS_LIVE_REQUESTED_TOKEN_TYPE:-$ACCESS_TOKEN_TYPE}"
client_assertion_type="${MINT_STS_LIVE_CLIENT_ASSERTION_TYPE:-$CLIENT_ASSERTION_TYPE}"
sts_base_url="$(url_without_trailing_slash "${MINT_STS_LIVE_STS_BASE_URL:-$(default_base_url "$MINT_STS_LIVE_TOKEN_ENDPOINT")}")"
metadata_endpoint="${MINT_STS_LIVE_METADATA_ENDPOINT:-$sts_base_url/.well-known/oauth-authorization-server}"
jwks_endpoint="${MINT_STS_LIVE_JWKS_ENDPOINT:-$sts_base_url/jwks}"
introspection_endpoint="${MINT_STS_LIVE_INTROSPECTION_ENDPOINT:-$sts_base_url/introspect}"
revocation_endpoint="${MINT_STS_LIVE_REVOCATION_ENDPOINT:-$sts_base_url/revoke}"
created_workdir=false
if [[ -n "${MINT_STS_LIVE_WORK_DIR:-}" ]]; then
  workdir="$MINT_STS_LIVE_WORK_DIR"
else
  workdir="$(mktemp -d "${TMPDIR:-/tmp}/mint-sts-real-okta-e2e.XXXXXX")"
  created_workdir=true
fi
mkdir -p "$workdir"
chmod 700 "$workdir"
compact_dir="$workdir/compact-inputs"
mkdir -p "$compact_dir"
chmod 700 "$compact_dir"

cleanup() {
  if [[ "${MINT_STS_LIVE_KEEP_WORKDIR:-false}" != "true" && "$created_workdir" == "true" ]]; then
    rm -rf "$workdir"
  fi
}
trap cleanup EXIT

subject_token_file="$compact_dir/subject-token.jwt"
actor_token_file="$compact_dir/actor-token.jwt"
normalize_compact_file "subject_token" "$MINT_STS_LIVE_SUBJECT_TOKEN_FILE" "$subject_token_file"
normalize_compact_file "actor_token" "$MINT_STS_LIVE_ACTOR_TOKEN_FILE" "$actor_token_file"
subject_hash="$(sha256_prefix <"$subject_token_file")"
actor_hash="$(sha256_prefix <"$actor_token_file")"

echo "real_okta_curl_e2e=starting"
echo "sts_base_url=$sts_base_url"
echo "token_endpoint=$MINT_STS_LIVE_TOKEN_ENDPOINT"
echo "audience=$MINT_STS_LIVE_AUDIENCE"
echo "scope=$MINT_STS_LIVE_SCOPE"
echo "subject_token_sha256_prefix=$subject_hash"
echo "actor_token_sha256_prefix=$actor_hash"
echo "secret_work_dir=$workdir"

check_get_status "livez" "$sts_base_url/livez"
check_get_status "readyz" "$sts_base_url/readyz"
check_get_json "metadata" "$metadata_endpoint" "$workdir/metadata.json"
check_get_json "jwks" "$jwks_endpoint" "$workdir/jwks.json"

if [[ -n "${MINT_STS_LIVE_CLIENT_ASSERTION_FILE:-}" ]]; then
  require_file MINT_STS_LIVE_CLIENT_ASSERTION_FILE
  client_assertion_file="$compact_dir/client-token.jwt"
  normalize_compact_file "client_assertion" \
    "$MINT_STS_LIVE_CLIENT_ASSERTION_FILE" \
    "$client_assertion_file"
  echo "client_assertion_sha256_prefix=$(sha256_prefix <"$client_assertion_file")"
else
  client_assertion_file=""
fi

build_exchange_args \
  "$actor_token_file" \
  "$MINT_STS_LIVE_AUDIENCE" \
  "$client_assertion_file"
bearer_args=("${exchange_args[@]}")
bearer_response="$workdir/bearer-response.json"
curl_exchange "bearer_exchange" "$bearer_response" "${bearer_args[@]}"
summarize_response "bearer" "$bearer_response"
bearer_token_file="$workdir/bearer-token.jwt"
extract_access_token "$bearer_response" >"$bearer_token_file"
chmod 600 "$bearer_token_file"

if [[ -n "${MINT_STS_LIVE_INTROSPECT_CLIENT_ASSERTION_FILE:-}" ]]; then
  require_file MINT_STS_LIVE_INTROSPECT_CLIENT_ASSERTION_FILE
  introspect_client_assertion_file="$compact_dir/client-introspect.jwt"
  normalize_compact_file "introspect_client_assertion" \
    "$MINT_STS_LIVE_INTROSPECT_CLIENT_ASSERTION_FILE" \
    "$introspect_client_assertion_file"
  introspect_response="$workdir/introspect-response.json"
  post_lifecycle \
    "introspection_before_revoke" \
    "$introspection_endpoint" \
    "$bearer_token_file" \
    "$introspect_client_assertion_file" \
    "$introspect_response"
  assert_introspection_active "introspection_before_revoke" "$introspect_response" "true"
  summarize_introspection "introspection_before_revoke" "$introspect_response"
else
  skip_or_fail "introspection_before_revoke" "MINT_STS_LIVE_INTROSPECT_CLIENT_ASSERTION_FILE_unset"
fi

if [[ -n "${MINT_STS_LIVE_REVOKE_CLIENT_ASSERTION_FILE:-}" && -n "${MINT_STS_LIVE_INTROSPECT_AFTER_REVOKE_CLIENT_ASSERTION_FILE:-}" ]]; then
  require_file MINT_STS_LIVE_REVOKE_CLIENT_ASSERTION_FILE
  require_file MINT_STS_LIVE_INTROSPECT_AFTER_REVOKE_CLIENT_ASSERTION_FILE
  revoke_client_assertion_file="$compact_dir/client-revoke.jwt"
  introspect_after_revoke_client_assertion_file="$compact_dir/client-introspect-after-revoke.jwt"
  normalize_compact_file "revoke_client_assertion" \
    "$MINT_STS_LIVE_REVOKE_CLIENT_ASSERTION_FILE" \
    "$revoke_client_assertion_file"
  normalize_compact_file "introspect_after_revoke_client_assertion" \
    "$MINT_STS_LIVE_INTROSPECT_AFTER_REVOKE_CLIENT_ASSERTION_FILE" \
    "$introspect_after_revoke_client_assertion_file"
  revoke_response="$workdir/revoke-response.json"
  post_lifecycle \
    "revocation" \
    "$revocation_endpoint" \
    "$bearer_token_file" \
    "$revoke_client_assertion_file" \
    "$revoke_response"
  after_revoke_response="$workdir/introspect-after-revoke-response.json"
  post_lifecycle \
    "introspection_after_revoke" \
    "$introspection_endpoint" \
    "$bearer_token_file" \
    "$introspect_after_revoke_client_assertion_file" \
    "$after_revoke_response"
  assert_introspection_active "introspection_after_revoke" "$after_revoke_response" "false"
  summarize_introspection "introspection_after_revoke" "$after_revoke_response"
else
  skip_or_fail "revocation" "MINT_STS_LIVE_REVOKE_CLIENT_ASSERTION_FILE_or_MINT_STS_LIVE_INTROSPECT_AFTER_REVOKE_CLIENT_ASSERTION_FILE_unset"
fi

actor_replay_response="$workdir/actor-replay-response.json"
curl_expect_oauth_error "actor_assertion_replay" "invalid_request" "$actor_replay_response" "${bearer_args[@]}"

dpop_response="$workdir/dpop-response.json"
if [[ -n "${MINT_STS_LIVE_DPOP_PROOF_FILE:-}" ]]; then
  require_file MINT_STS_LIVE_DPOP_ACTOR_TOKEN_FILE
  require_file MINT_STS_LIVE_DPOP_PROOF_FILE
  dpop_actor_token_file="$compact_dir/actor-dpop.jwt"
  dpop_proof_file="$compact_dir/dpop-proof.jwt"
  normalize_compact_file "dpop_actor_token" \
    "$MINT_STS_LIVE_DPOP_ACTOR_TOKEN_FILE" \
    "$dpop_actor_token_file"
  normalize_compact_file "dpop_proof" "$MINT_STS_LIVE_DPOP_PROOF_FILE" "$dpop_proof_file"
  if [[ -n "${MINT_STS_LIVE_DPOP_CLIENT_ASSERTION_FILE:-}" ]]; then
    dpop_client_assertion_file="$compact_dir/client-dpop.jwt"
    normalize_compact_file "dpop_client_assertion" \
      "$MINT_STS_LIVE_DPOP_CLIENT_ASSERTION_FILE" \
      "$dpop_client_assertion_file"
  else
    dpop_client_assertion_file="$client_assertion_file"
  fi
  build_exchange_args \
    "$dpop_actor_token_file" \
    "$MINT_STS_LIVE_AUDIENCE" \
    "$dpop_client_assertion_file"
  dpop_args=("${exchange_args[@]}")
  dpop_header_file="$workdir/dpop-header.txt"
  write_dpop_header_file "$dpop_proof_file" "$dpop_header_file"
  echo "dpop_proof_sha256_prefix=$(sha256_prefix <"$dpop_proof_file")"
  echo "dpop_actor_token_sha256_prefix=$(sha256_prefix <"$dpop_actor_token_file")"
  echo "dpop_proof_contract=htm_POST_htu_token_endpoint_fresh_jti_public_jwk"
  curl_exchange "dpop_exchange" "$dpop_response" \
    -H "@$dpop_header_file" \
    "${dpop_args[@]}"
  summarize_response "dpop" "$dpop_response"

  if [[ -n "${MINT_STS_LIVE_DPOP_REPLAY_ACTOR_TOKEN_FILE:-}" ]]; then
    require_file MINT_STS_LIVE_DPOP_REPLAY_ACTOR_TOKEN_FILE
    dpop_replay_actor_token_file="$compact_dir/actor-dpop-replay.jwt"
    normalize_compact_file "dpop_replay_actor_token" \
      "$MINT_STS_LIVE_DPOP_REPLAY_ACTOR_TOKEN_FILE" \
      "$dpop_replay_actor_token_file"
    if [[ -n "${MINT_STS_LIVE_DPOP_REPLAY_CLIENT_ASSERTION_FILE:-}" ]]; then
      dpop_replay_client_assertion_file="$compact_dir/client-dpop-replay.jwt"
      normalize_compact_file "dpop_replay_client_assertion" \
        "$MINT_STS_LIVE_DPOP_REPLAY_CLIENT_ASSERTION_FILE" \
        "$dpop_replay_client_assertion_file"
    else
      dpop_replay_client_assertion_file="$client_assertion_file"
    fi
    build_exchange_args \
      "$dpop_replay_actor_token_file" \
      "$MINT_STS_LIVE_AUDIENCE" \
      "$dpop_replay_client_assertion_file"
    dpop_replay_args=("${exchange_args[@]}")
    curl_expect_oauth_error "dpop_proof_replay" "invalid_dpop_proof" "$workdir/dpop-replay-response.json" \
      -H "@$dpop_header_file" \
      "${dpop_replay_args[@]}"
  else
    skip_or_fail "dpop_proof_replay" "MINT_STS_LIVE_DPOP_REPLAY_ACTOR_TOKEN_FILE_unset"
  fi

  if [[ -n "${MINT_STS_LIVE_DPOP_MISMATCH_PROOF_FILE:-}" && -n "${MINT_STS_LIVE_DPOP_MISMATCH_ACTOR_TOKEN_FILE:-}" ]]; then
    require_file MINT_STS_LIVE_DPOP_MISMATCH_PROOF_FILE
    require_file MINT_STS_LIVE_DPOP_MISMATCH_ACTOR_TOKEN_FILE
    dpop_mismatch_actor_token_file="$compact_dir/actor-dpop-mismatch.jwt"
    dpop_mismatch_proof_file="$compact_dir/dpop-wrong-htu.jwt"
    normalize_compact_file "dpop_mismatch_actor_token" \
      "$MINT_STS_LIVE_DPOP_MISMATCH_ACTOR_TOKEN_FILE" \
      "$dpop_mismatch_actor_token_file"
    normalize_compact_file "dpop_mismatch_proof" \
      "$MINT_STS_LIVE_DPOP_MISMATCH_PROOF_FILE" \
      "$dpop_mismatch_proof_file"
    if [[ -n "${MINT_STS_LIVE_DPOP_MISMATCH_CLIENT_ASSERTION_FILE:-}" ]]; then
      dpop_mismatch_client_assertion_file="$compact_dir/client-dpop-mismatch.jwt"
      normalize_compact_file "dpop_mismatch_client_assertion" \
        "$MINT_STS_LIVE_DPOP_MISMATCH_CLIENT_ASSERTION_FILE" \
        "$dpop_mismatch_client_assertion_file"
    else
      dpop_mismatch_client_assertion_file="$client_assertion_file"
    fi
    build_exchange_args \
      "$dpop_mismatch_actor_token_file" \
      "$MINT_STS_LIVE_AUDIENCE" \
      "$dpop_mismatch_client_assertion_file"
    dpop_mismatch_args=("${exchange_args[@]}")
    dpop_mismatch_header_file="$workdir/dpop-mismatch-header.txt"
    write_dpop_header_file "$dpop_mismatch_proof_file" "$dpop_mismatch_header_file"
    curl_expect_oauth_error "dpop_proof_mismatch" "invalid_dpop_proof" "$workdir/dpop-mismatch-response.json" \
      -H "@$dpop_mismatch_header_file" \
      "${dpop_mismatch_args[@]}"
  else
    skip_or_fail "dpop_proof_mismatch" "MINT_STS_LIVE_DPOP_MISMATCH_PROOF_FILE_or_MINT_STS_LIVE_DPOP_MISMATCH_ACTOR_TOKEN_FILE_unset"
  fi
elif [[ "${MINT_STS_LIVE_ALLOW_DPOP_SKIP:-false}" == "true" ]]; then
  echo "dpop_exchange=skipped reason=MINT_STS_LIVE_ALLOW_DPOP_SKIP=true"
else
  echo "missing required env: MINT_STS_LIVE_DPOP_PROOF_FILE" >&2
  echo "set MINT_STS_LIVE_DPOP_PROOF_FILE to a fresh proof for this token endpoint, or set MINT_STS_LIVE_ALLOW_DPOP_SKIP=true for partial local debugging" >&2
  exit 2
fi

if [[ -n "${MINT_STS_LIVE_INVALID_TARGET_AUDIENCE:-}" && -n "${MINT_STS_LIVE_INVALID_TARGET_ACTOR_TOKEN_FILE:-}" ]]; then
  require_file MINT_STS_LIVE_INVALID_TARGET_ACTOR_TOKEN_FILE
  invalid_target_actor_token_file="$compact_dir/actor-invalid-target.jwt"
  normalize_compact_file "invalid_target_actor_token" \
    "$MINT_STS_LIVE_INVALID_TARGET_ACTOR_TOKEN_FILE" \
    "$invalid_target_actor_token_file"
  if [[ -n "${MINT_STS_LIVE_INVALID_TARGET_CLIENT_ASSERTION_FILE:-}" ]]; then
    invalid_target_client_assertion_file="$compact_dir/client-invalid-target.jwt"
    normalize_compact_file "invalid_target_client_assertion" \
      "$MINT_STS_LIVE_INVALID_TARGET_CLIENT_ASSERTION_FILE" \
      "$invalid_target_client_assertion_file"
  else
    invalid_target_client_assertion_file="$client_assertion_file"
  fi
  build_exchange_args \
    "$invalid_target_actor_token_file" \
    "$MINT_STS_LIVE_INVALID_TARGET_AUDIENCE" \
    "$invalid_target_client_assertion_file"
  invalid_target_args=("${exchange_args[@]}")
  curl_expect_oauth_error "invalid_target" "invalid_target" "$workdir/invalid-target-response.json" "${invalid_target_args[@]}"
else
  skip_or_fail "invalid_target" "MINT_STS_LIVE_INVALID_TARGET_AUDIENCE_or_MINT_STS_LIVE_INVALID_TARGET_ACTOR_TOKEN_FILE_unset"
fi

echo "real_okta_curl_e2e=pass"
