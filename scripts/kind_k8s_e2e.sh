#!/usr/bin/env bash
set -euo pipefail

cluster="${KIND_CLUSTER_NAME:-qumint-sts-e2e-$$}"
image="${QUMINT_STS_IMAGE:-qumint-sts:e2e-$(date +%Y%m%d%H%M%S)}"
port="${QUMINT_STS_E2E_PORT:-18080}"
workdir="$(mktemp -d "${TMPDIR:-/tmp}/qumint-sts-k8s-e2e.XXXXXX")"
pf_pid=""

cleanup() {
  if [[ -n "$pf_pid" ]]; then
    kill "$pf_pid" >/dev/null 2>&1 || true
    wait "$pf_pid" 2>/dev/null || true
    pf_pid=""
  fi
  kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
  rm -rf "$workdir"
}
trap cleanup EXIT

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 1
  }
}

need docker
need kind
need kubectl
need python3
need curl

echo "kind_e2e=starting"
echo "cluster=$cluster"
echo "image=$image"
echo "port=$port"

python3 - <<'PY' "$workdir" "http://127.0.0.1:${port}"
import base64
import hashlib
import json
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes

out = Path(sys.argv[1])
issuer = sys.argv[2]
token_endpoint = f"{issuer}/token"
now = int(time.time())

def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

def int_b64u(value: int) -> str:
    length = (value.bit_length() + 7) // 8
    return b64u(value.to_bytes(length, "big"))

def keypair(kid: str):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.private_numbers()
    public = numbers.public_numbers
    private_jwk = {
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": int_b64u(public.n),
        "e": int_b64u(public.e),
        "d": int_b64u(numbers.d),
        "p": int_b64u(numbers.p),
        "q": int_b64u(numbers.q),
        "dp": int_b64u(numbers.dmp1),
        "dq": int_b64u(numbers.dmq1),
        "qi": int_b64u(numbers.iqmp),
    }
    public_jwk = {k: private_jwk[k] for k in ["kty", "kid", "use", "alg", "n", "e"]}
    return private, private_jwk, public_jwk

def sign_jwt(private, kid: str, claims: dict, typ: str = "JWT") -> str:
    header = {"alg": "RS256", "kid": kid, "typ": typ}
    signing_input = ".".join(
        b64u(json.dumps(part, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        for part in [header, claims]
    )
    sig = private.sign(signing_input.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{b64u(sig)}"

sts_private, sts_private_jwk, sts_public_jwk = keypair("sts-key-1")
idp_private, _, idp_public_jwk = keypair("idp-key-1")
actor_private, _, actor_public_jwk = keypair("chat-mcp-actor-key-1")
client_private, _, client_public_jwk = keypair("chat-mcp-client-key-1")

def subject_token(jti: str) -> str:
    return sign_jwt(
        idp_private,
        "idp-key-1",
        {
            "iss": "https://idp.invalid",
            "sub": "user@example.invalid",
            "aud": "api://subject",
            "scope": "chat.read chat.write",
            "iat": now,
            "nbf": now - 5,
            "exp": now + 600,
            "jti": jti,
        },
    )

def actor_token(jti: str, subject: str) -> str:
    sub_tok_hash = b64u(hashlib.sha256(subject.encode("ascii")).digest())
    return sign_jwt(
        actor_private,
        "chat-mcp-actor-key-1",
        {
            "iss": "chat-mcp",
            "sub": "chat-mcp",
            "aud": token_endpoint,
            "sub_tok_hash": sub_tok_hash,
            "iat": now,
            "nbf": now - 5,
            "exp": now + 300,
            "jti": jti,
        },
    )

def client_assertion(jti: str, aud: str) -> str:
    return sign_jwt(
        client_private,
        "chat-mcp-client-key-1",
        {
            "iss": "chat-mcp",
            "sub": "chat-mcp",
            "aud": aud,
            "iat": now,
            "nbf": now - 5,
            "exp": now + 300,
            "jti": jti,
        },
    )

subject1 = subject_token("subject-e2e-1")
subject2 = subject_token("subject-e2e-dpop-1")

files = {
    "obo_sts_private_key.json": json.dumps(sts_private_jwk),
    "actor_jwks.json": json.dumps({"keys": [actor_public_jwk]}),
    "client_jwks.json": json.dumps({"keys": [client_public_jwk]}),
    "idp_jwks.json": json.dumps({"keys": [idp_public_jwk]}),
    "subject.jwt": subject1,
    "actor.jwt": actor_token("actor-e2e-1", subject1),
    "subject-dpop.jwt": subject2,
    "actor-dpop.jwt": actor_token("actor-e2e-dpop-1", subject2),
    "client-introspect.jwt": client_assertion("client-introspect-e2e-1", f"{issuer}/introspect"),
    "client-revoke.jwt": client_assertion("client-revoke-e2e-1", f"{issuer}/revoke"),
    "client-introspect-after.jwt": client_assertion("client-introspect-e2e-2", f"{issuer}/introspect"),
    "meta.json": json.dumps({"issuer": issuer, "token_endpoint": token_endpoint}),
}
for name, content in files.items():
    path = out / name
    path.write_text(content)
    if name.endswith(".json") or name.endswith(".jwt"):
        path.chmod(0o600)
PY

echo "docker_build=start"
docker build -t "$image" .
echo "docker_build=pass"

echo "kind_create=start"
kind create cluster --name "$cluster" --wait 90s
kind load docker-image "$image" --name "$cluster"
echo "kind_create=pass"

kubectl create namespace qumint-sts
kubectl -n qumint-sts create configmap qumint-sts-config \
  --from-literal=IDP_ISSUER=https://idp.invalid \
  --from-literal=EXPECTED_SUBJECT_AUD=api://subject \
  --from-literal=OBO_STS_ISSUER="http://127.0.0.1:${port}" \
  --from-literal=ACTOR_IDS=chat-mcp \
  --from-literal=CLIENT_IDS=chat-mcp \
  --from-literal=GATEWAY_ACTOR_ID=chat-mcp \
  --from-literal=STS_TOKEN_EXCHANGE_MODE=delegation \
  --from-literal=CLIENT_AUTH_POLICY=auto \
  --from-literal=STS_SIGNING_PROVIDER=file \
  --from-literal=STS_SIGNING_KID=sts-key-1 \
  --from-literal=STS_SIGNING_ALG=RS256 \
  --from-literal=STS_PQC_PREFERRED=false \
  --from-literal=STS_ALLOW_NON_PQC=true \
  --from-literal=STS_INBOUND_PQC_PREFERRED=false \
  --from-literal=STS_ALLOW_NON_PQC_INBOUND=true \
  --from-literal=STS_INBOUND_ASSERTION_ALGS=RS256 \
  --from-literal=STS_SUBJECT_TOKEN_SIGNING_ALGS=RS256 \
  --from-literal=STS_SECRETS_DIR=/run/secrets/sts \
  --from-literal=STS_REPLAY_BACKEND=memory \
  --from-literal=STS_REVOCATION_BACKEND=memory \
  --from-literal=STS_HTTP_ADDR=0.0.0.0:8888 \
  --from-literal=ALLOW_INSECURE_HTTP_BIND=true \
  --from-literal=STS_ENABLE_METRICS=true \
  --from-literal=LOG_FORMAT=json \
  --from-literal=LOG_LEVEL=info \
  --from-literal='TARGET_POLICY_JSON={"api://chat-mcp":{"allowed_scopes":["chat.read","chat.write"],"default_scopes":["chat.read"]}}'

kubectl -n qumint-sts create secret generic qumint-sts-secrets \
  --from-file=obo_sts_private_key.json="$workdir/obo_sts_private_key.json" \
  --from-file=actor_jwks.json="$workdir/actor_jwks.json" \
  --from-file=client_jwks.json="$workdir/client_jwks.json" \
  --from-file=idp_jwks.json="$workdir/idp_jwks.json"

kubectl apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata:
  name: qumint-sts
  namespace: qumint-sts
  labels:
    app.kubernetes.io/name: qumint-sts
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: qumint-sts
  template:
    metadata:
      labels:
        app.kubernetes.io/name: qumint-sts
      annotations:
        qumint-sts.io/secret-revision: e2e-initial
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        fsGroup: 10001
        fsGroupChangePolicy: OnRootMismatch
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: sts
          image: ${image}
          imagePullPolicy: IfNotPresent
          args: ["serve"]
          ports:
            - name: http
              containerPort: 8888
          envFrom:
            - configMapRef:
                name: qumint-sts-config
          env:
            - name: OBO_STS_KEY_FILE
              value: /run/secrets/sts/obo_sts_private_key.json
            - name: ACTOR_JWKS_FILE
              value: /run/secrets/sts/actor_jwks.json
            - name: CLIENT_JWKS_FILE
              value: /run/secrets/sts/client_jwks.json
            - name: IDP_JWKS_FILE
              value: /run/secrets/sts/idp_jwks.json
          volumeMounts:
            - name: sts-secrets
              mountPath: /run/secrets/sts
              readOnly: true
          readinessProbe:
            httpGet:
              path: /readyz
              port: http
          livenessProbe:
            httpGet:
              path: /livez
              port: http
      volumes:
        - name: sts-secrets
          secret:
            secretName: qumint-sts-secrets
            defaultMode: 0440
---
apiVersion: v1
kind: Service
metadata:
  name: qumint-sts
  namespace: qumint-sts
spec:
  selector:
    app.kubernetes.io/name: qumint-sts
  ports:
    - name: http
      port: 8888
      targetPort: http
YAML

kubectl -n qumint-sts rollout status deploy/qumint-sts --timeout=120s
kubectl -n qumint-sts get pods -o wide
initial_pod_name="$(kubectl -n qumint-sts get pod -l app.kubernetes.io/name=qumint-sts -o jsonpath='{.items[0].metadata.name}')"
initial_pod_uid="$(kubectl -n qumint-sts get "pod/${initial_pod_name}" -o jsonpath='{.metadata.uid}')"
initial_revision="$(kubectl -n qumint-sts get deployment qumint-sts -o jsonpath='{.spec.template.metadata.annotations.qumint-sts\.io/secret-revision}')"
if [[ "$initial_revision" != "e2e-initial" ]]; then
  echo "secret_revision_initial=fail value=$initial_revision" >&2
  exit 1
fi
echo "secret_revision_initial=pass"

kubectl -n qumint-sts patch deployment qumint-sts \
  -p '{"spec":{"template":{"metadata":{"annotations":{"qumint-sts.io/secret-revision":"e2e-rotated"}}}}}'
kubectl -n qumint-sts rollout status deploy/qumint-sts --timeout=120s
kubectl -n qumint-sts wait --for=delete "pod/${initial_pod_name}" --timeout=120s
rotated_pod_uid="$(kubectl -n qumint-sts get pod -l app.kubernetes.io/name=qumint-sts -o jsonpath='{.items[0].metadata.uid}')"
rotated_revision="$(kubectl -n qumint-sts get deployment qumint-sts -o jsonpath='{.spec.template.metadata.annotations.qumint-sts\.io/secret-revision}')"
if [[ "$rotated_revision" != "e2e-rotated" ]]; then
  echo "secret_revision_rotated=fail value=$rotated_revision" >&2
  exit 1
fi
if [[ "$initial_pod_uid" == "$rotated_pod_uid" ]]; then
  echo "secret_revision_rollout=fail pod_uid_unchanged=$rotated_pod_uid" >&2
  exit 1
fi
echo "secret_revision_rollout=pass"
kubectl -n qumint-sts get pods -o wide

kubectl -n qumint-sts port-forward svc/qumint-sts "${port}:8888" >"$workdir/port-forward.log" 2>&1 &
pf_pid="$!"
for _ in {1..30}; do
  if curl -fsS "http://127.0.0.1:${port}/livez" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

base="http://127.0.0.1:${port}"
echo "endpoint_check=livez status=$(curl -fsS -o /dev/null -w '%{http_code}' "$base/livez")"
echo "endpoint_check=readyz status=$(curl -fsS -o /dev/null -w '%{http_code}' "$base/readyz")"
echo "endpoint_check=metadata issuer=$(curl -fsS "$base/.well-known/oauth-authorization-server" | python3 -c 'import json,sys; print(json.load(sys.stdin)["issuer"])')"
echo "endpoint_check=jwks kid=$(curl -fsS "$base/jwks" | python3 -c 'import json,sys; print(json.load(sys.stdin)["keys"][0]["kid"])')"

token_response="$workdir/token-response.json"
curl -fsS -X POST "$base/token" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange' \
  --data-urlencode "subject_token=$(cat "$workdir/subject.jwt")" \
  --data-urlencode 'subject_token_type=urn:ietf:params:oauth:token-type:access_token' \
  --data-urlencode "actor_token=$(cat "$workdir/actor.jwt")" \
  --data-urlencode 'actor_token_type=urn:ietf:params:oauth:token-type:jwt' \
  --data-urlencode 'audience=api://chat-mcp' \
  --data-urlencode 'scope=chat.read' >"$token_response"

access_token="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["access_token"])' "$token_response")"
python3 - <<'PY' "$access_token"
import base64, json, sys
payload = sys.argv[1].split(".")[1]
payload += "=" * (-len(payload) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload))
print("token_exchange=pass")
print(f"claims.sub={claims.get('sub')}")
print(f"claims.act.sub={claims.get('act', {}).get('sub')}")
print(f"claims.aud={claims.get('aud')}")
print(f"claims.scope={claims.get('scope')}")
PY

introspect_response="$workdir/introspect-response.json"
curl -fsS -X POST "$base/introspect" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode "token=$access_token" \
  --data-urlencode 'client_id=chat-mcp' \
  --data-urlencode 'client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer' \
  --data-urlencode "client_assertion=$(cat "$workdir/client-introspect.jwt")" >"$introspect_response"
python3 - <<'PY' "$introspect_response"
import json, sys
body = json.load(open(sys.argv[1]))
print(f"introspection.active={body.get('active')}")
print(f"introspection.sub={body.get('sub')}")
print(f"introspection.act.sub={body.get('act', {}).get('sub')}")
PY

curl -fsS -X POST "$base/revoke" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode "token=$access_token" \
  --data-urlencode 'client_id=chat-mcp' \
  --data-urlencode 'client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer' \
  --data-urlencode "client_assertion=$(cat "$workdir/client-revoke.jwt")" >/dev/null
echo "revocation=pass"

curl -fsS -X POST "$base/introspect" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode "token=$access_token" \
  --data-urlencode 'client_id=chat-mcp' \
  --data-urlencode 'client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer' \
  --data-urlencode "client_assertion=$(cat "$workdir/client-introspect-after.jwt")" >"$workdir/introspect-after-revoke-response.json"
python3 - <<'PY' "$workdir/introspect-after-revoke-response.json"
import json, sys
body = json.load(open(sys.argv[1]))
print(f"introspection_after_revoke.active={body.get('active')}")
PY

echo "dpop_exchange=start"
cargo run --quiet -p qumint-sts-cli -- dpop key generate --out "$workdir/dpop-private.jwk" >/dev/null
cargo run --quiet -p qumint-sts-cli -- exchange \
  --token-endpoint "$base/token" \
  --dpop-htu "$base/token" \
  --subject-token-file "$workdir/subject-dpop.jwt" \
  --actor-token-file "$workdir/actor-dpop.jwt" \
  --audience api://chat-mcp \
  --scope chat.read \
  --dpop-key-file "$workdir/dpop-private.jwk" \
  --jwks-url "$base/jwks" \
  --output redacted | sed -E 's/(dpop_holder_jkt_sha256_prefix=).*/\1<redacted>/'

echo "logs_tail=begin"
kubectl -n qumint-sts logs deploy/qumint-sts --tail=30 | sed -E 's/(access_token|subject_token|actor_token|client_assertion)=[^ ]+/\1=<redacted>/g'
echo "logs_tail=end"
echo "kind_e2e=pass"
