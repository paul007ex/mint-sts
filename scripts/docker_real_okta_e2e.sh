#!/usr/bin/env bash
set -euo pipefail

# Build/run the local Docker image and execute the real-tenant curl E2E harness
# against the container. This script does not create tenant tokens, actor
# assertions, client assertions, DPoP proofs, keys, or JWKS files.

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 2
  }
}

require_dir() {
  local name="$1"
  local path="${!name:-}"
  if [[ -z "$path" ]]; then
    echo "missing required env: $name" >&2
    exit 2
  fi
  if [[ ! -d "$path" ]]; then
    echo "required directory is missing: $name=$path" >&2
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

need curl
need docker

require_file MINT_STS_DOCKER_ENV_FILE
require_dir MINT_STS_DOCKER_SECRET_DIR

image="${MINT_STS_DOCKER_IMAGE:-mint-sts:live-e2e}"
port="${MINT_STS_DOCKER_PORT:-19082}"
container="${MINT_STS_DOCKER_CONTAINER_NAME:-mint-sts-live-e2e-$$}"
base_url="http://127.0.0.1:${port}"
state_dir="${MINT_STS_DOCKER_STATE_DIR:-}"
state_dir_is_temp=false

if [[ -z "$state_dir" ]]; then
  state_dir="$(mktemp -d "${TMPDIR:-/tmp}/mint-sts-docker-state.XXXXXX")"
  state_dir_is_temp=true
fi
mkdir -p "$state_dir/replay" "$state_dir/revoke"
# The runtime image runs as a non-root `sts` user. These local proof
# directories contain bounded replay/revocation markers, not secrets.
chmod 0777 "$state_dir" "$state_dir/replay" "$state_dir/revoke"

cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  if [[ "$state_dir_is_temp" == "true" ]]; then
    rm -rf "$state_dir"
  fi
}
trap cleanup EXIT

echo "docker_live_e2e=building image=$image target=runtime"
docker build --target runtime -t "$image" .

echo "docker_live_e2e=starting container=$container port=$port"
docker run -d --rm \
  --name "$container" \
  -p "127.0.0.1:${port}:8888" \
  --env-file "$MINT_STS_DOCKER_ENV_FILE" \
  -e "STS_HTTP_ADDR=0.0.0.0:8888" \
  -e "OBO_STS_ISSUER=$base_url" \
  -e "ALLOW_INSECURE_HTTP_BIND=true" \
  -e "STS_SECRETS_DIR=/run/secrets/sts" \
  -e "STS_REPLAY_DIR=/var/lib/mint-sts/replay" \
  -e "STS_REVOCATION_DIR=/var/lib/mint-sts/revoke" \
  -v "$MINT_STS_DOCKER_SECRET_DIR:/run/secrets/sts:ro" \
  -v "$state_dir:/var/lib/mint-sts:rw" \
  "$image" serve >/dev/null

ready=false
for _ in $(seq 1 60); do
  if curl -fsS "$base_url/livez" >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 1
done

if [[ "$ready" != "true" ]]; then
  echo "docker_live_e2e=failed reason=container_livez_timeout" >&2
  echo "container logs are not printed automatically because runtime logs may contain deployment-specific values" >&2
  exit 1
fi

echo "docker_live_e2e=container_ready base_url=$base_url"

MINT_STS_LIVE_STS_BASE_URL="$base_url" \
MINT_STS_LIVE_TOKEN_ENDPOINT="$base_url/token" \
  ./scripts/real_okta_curl_e2e.sh

echo "docker_live_e2e=pass"
