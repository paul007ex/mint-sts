#!/usr/bin/env bash
set -euo pipefail

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 1
  }
}

need cargo
need docker
need openssl
need python3

workdir="$(mktemp -d "${TMPDIR:-/tmp}/qumint-sts-redis-tls.XXXXXX")"
container="qumint-sts-redis-tls-$$"
# Keep fixture credentials URL-safe. This value is embedded in a rediss://
# userinfo field below; raw base64 can contain '/', '+', or '=' and make the
# Rust client parse a different URL than redis-cli's raw -a password path.
password="$(openssl rand -hex 32 | tr -d '\n')"
port="${STS_REDIS_TLS_FIXTURE_PORT:-}"

cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$workdir"
}
trap cleanup EXIT

if [[ -z "$port" ]]; then
  port="$(python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.bind(("127.0.0.1", 0))
    print(s.getsockname()[1])
PY
)"
fi

cat >"$workdir/server.ext" <<'EOF_CERT'
subjectAltName = DNS:localhost,IP:127.0.0.1
extendedKeyUsage = serverAuth
EOF_CERT

cat >"$workdir/client.ext" <<'EOF_CERT'
extendedKeyUsage = clientAuth
EOF_CERT

openssl req -x509 -newkey rsa:3072 -sha256 -days 1 -nodes \
  -subj "/CN=qumint-sts-redis-test-ca" \
  -keyout "$workdir/ca.key" \
  -out "$workdir/ca.crt" >/dev/null 2>&1

openssl req -newkey rsa:3072 -nodes \
  -subj "/CN=localhost" \
  -keyout "$workdir/server.key" \
  -out "$workdir/server.csr" >/dev/null 2>&1

openssl x509 -req -sha256 -days 1 \
  -in "$workdir/server.csr" \
  -CA "$workdir/ca.crt" \
  -CAkey "$workdir/ca.key" \
  -CAcreateserial \
  -extfile "$workdir/server.ext" \
  -out "$workdir/server.crt" >/dev/null 2>&1

openssl req -newkey rsa:3072 -nodes \
  -subj "/CN=qumint-sts-client" \
  -keyout "$workdir/client.key" \
  -out "$workdir/client.csr" >/dev/null 2>&1

openssl x509 -req -sha256 -days 1 \
  -in "$workdir/client.csr" \
  -CA "$workdir/ca.crt" \
  -CAkey "$workdir/ca.key" \
  -CAcreateserial \
  -extfile "$workdir/client.ext" \
  -out "$workdir/client.crt" >/dev/null 2>&1

docker run -d --name "$container" \
  -p "127.0.0.1:${port}:6380" \
  -v "$workdir:/tls:ro" \
  redis:7-alpine \
  redis-server \
    --port 0 \
    --tls-port 6380 \
    --tls-cert-file /tls/server.crt \
    --tls-key-file /tls/server.key \
    --tls-ca-cert-file /tls/ca.crt \
    --tls-auth-clients yes \
    --requirepass "$password" \
    --save "" \
    --appendonly no >/dev/null

for _ in {1..30}; do
  if docker exec "$container" redis-cli \
    --tls \
    --cert /tls/client.crt \
    --key /tls/client.key \
    --cacert /tls/ca.crt \
    -a "$password" \
    -p 6380 PING >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

if ! docker exec "$container" redis-cli \
  --tls \
  --cert /tls/client.crt \
  --key /tls/client.key \
  --cacert /tls/ca.crt \
  -a "$password" \
  -p 6380 PING >/dev/null 2>&1; then
  echo "redis TLS fixture did not become ready" >&2
  docker logs "$container" >&2 || true
  exit 1
fi

echo "redis_tls_fixture=ready"
echo "redis_tls_fixture_url=rediss://<redacted>@localhost:${port}/0"

STS_REDIS_TEST_URL="rediss://:${password}@localhost:${port}/0" \
STS_REDIS_TEST_WRONG_CREDENTIAL_URL="rediss://:wrong-password@localhost:${port}/0" \
STS_REDIS_TEST_TLS_CA_FILE="$workdir/ca.crt" \
STS_REDIS_TEST_TLS_CLIENT_CERT_FILE="$workdir/client.crt" \
STS_REDIS_TEST_TLS_CLIENT_KEY_FILE="$workdir/client.key" \
  cargo test -p sts-replay --features redis-state \
    redis_store::tests::redis_live_shared_state_round_trips -- --ignored --exact

echo "redis_tls_fixture=pass"
