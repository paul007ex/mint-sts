#!/usr/bin/env python3
"""Generate fresh file-backed live Okta STS lab inputs.

This helper does not mint subject tokens. It consumes an existing real subject
token file and writes fresh actor assertions, client assertions, and DPoP
proofs for `scripts/real_okta_curl_e2e.sh`.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import secrets
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
    from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
except ImportError as error:  # pragma: no cover - exercised by operators without dependency.
    raise SystemExit(
        "missing Python dependency: cryptography. "
        "Install it in your local tooling venv before running this lab helper."
    ) from error


CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
JWT_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:jwt"


@dataclass(frozen=True)
class GeneratedFiles:
    actor_bearer: Path
    actor_dpop: Path
    actor_dpop_replay: Path
    actor_dpop_mismatch: Path
    actor_invalid_target: Path
    client_token: Path
    client_dpop: Path
    client_dpop_replay: Path
    client_dpop_mismatch: Path
    client_invalid_target: Path
    client_introspect: Path
    client_revoke: Path
    client_introspect_after: Path
    dpop_proof: Path
    dpop_mismatch_proof: Path
    env_file: Path


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def int_to_b64u(value: int) -> str:
    length = max(1, (value.bit_length() + 7) // 8)
    return b64u(value.to_bytes(length, "big"))


def sha256_prefix(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def compact_json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def signing_input(header: dict[str, Any], claims: dict[str, Any]) -> str:
    return f"{b64u(compact_json(header))}.{b64u(compact_json(claims))}"


def load_rsa_private_jwk(path: Path) -> rsa.RSAPrivateKey:
    try:
        jwk = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise SystemExit(f"failed to read RSA private JWK: {path}") from error
    if not isinstance(jwk, dict) or jwk.get("kty") != "RSA":
        raise SystemExit("actor/client private JWK must be an RSA JWK object")
    required = ["n", "e", "d", "p", "q", "dp", "dq", "qi"]
    missing = [name for name in required if not isinstance(jwk.get(name), str)]
    if missing:
        raise SystemExit(f"RSA private JWK missing required members: {', '.join(missing)}")

    def value(name: str) -> int:
        return int.from_bytes(b64u_decode(str(jwk[name])), "big")

    public_numbers = rsa.RSAPublicNumbers(e=value("e"), n=value("n"))
    private_numbers = rsa.RSAPrivateNumbers(
        p=value("p"),
        q=value("q"),
        d=value("d"),
        dmp1=value("dp"),
        dmq1=value("dq"),
        iqmp=value("qi"),
        public_numbers=public_numbers,
    )
    return private_numbers.private_key()


def rsa_public_jwk(private_key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    numbers = private_key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": int_to_b64u(numbers.n),
        "e": int_to_b64u(numbers.e),
    }


def sign_rs256(private_key: rsa.RSAPrivateKey, kid: str, claims: dict[str, Any]) -> str:
    header = {"alg": "RS256", "kid": kid, "typ": "JWT"}
    body = signing_input(header, claims)
    signature = private_key.sign(body.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{body}.{b64u(signature)}"


def sign_es256(private_key: ec.EllipticCurvePrivateKey, claims: dict[str, Any]) -> str:
    public = private_key.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": int_to_b64u(public.x),
        "y": int_to_b64u(public.y),
        "alg": "ES256",
    }
    header = {"alg": "ES256", "typ": "dpop+jwt", "jwk": jwk}
    body = signing_input(header, claims)
    der_signature = private_key.sign(body.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r_value, s_value = utils.decode_dss_signature(der_signature)
    signature = r_value.to_bytes(32, "big") + s_value.to_bytes(32, "big")
    return f"{body}.{b64u(signature)}"


def actor_assertion(
    private_key: rsa.RSAPrivateKey,
    *,
    actor_id: str,
    kid: str,
    audience: str,
    subject_token: str,
    now: int,
    ttl_seconds: int,
) -> str:
    claims = {
        "iss": actor_id,
        "sub": actor_id,
        "aud": audience,
        "jti": secrets.token_urlsafe(18),
        "iat": now,
        "nbf": now - 5,
        "exp": now + ttl_seconds,
        "sub_tok_hash": b64u(hashlib.sha256(subject_token.encode("utf-8")).digest()),
    }
    return sign_rs256(private_key, kid, claims)


def client_assertion(
    private_key: rsa.RSAPrivateKey,
    *,
    client_id: str,
    kid: str,
    audience: str,
    now: int,
    ttl_seconds: int,
) -> str:
    claims = {
        "iss": client_id,
        "sub": client_id,
        "aud": audience,
        "jti": secrets.token_urlsafe(18),
        "iat": now,
        "nbf": now - 5,
        "exp": now + ttl_seconds,
    }
    return sign_rs256(private_key, kid, claims)


def dpop_proof(*, htm: str, htu: str, now: int) -> str:
    private_key = ec.generate_private_key(ec.SECP256R1())
    claims = {
        "htm": htm,
        "htu": htu,
        "iat": now,
        "jti": secrets.token_urlsafe(18),
    }
    return sign_es256(private_key, claims)


def write_secret(path: Path, value: str) -> None:
    path.write_text(value, encoding="utf-8")
    path.chmod(0o600)


def endpoint(base: str, suffix: str) -> str:
    return f"{base.rstrip('/')}/{suffix.lstrip('/')}"


def generate(args: argparse.Namespace) -> tuple[GeneratedFiles, dict[str, Any]]:
    subject_token = args.subject_token_file.read_text(encoding="utf-8").strip()
    if not subject_token:
        raise SystemExit("subject token file is empty")
    if args.ttl_seconds <= 0 or args.ttl_seconds > 600:
        raise SystemExit("--ttl-seconds must be between 1 and 600")

    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir.chmod(0o700)

    private_key = load_rsa_private_jwk(args.actor_private_jwk)
    actor_kid = args.actor_kid or f"{args.actor_id}-key-1"
    client_id = args.client_id or args.actor_id
    client_kid = args.client_kid or f"{client_id}-key-1"
    now = int(time.time())
    sts_issuer = args.sts_issuer.rstrip("/")
    token_endpoint = args.token_endpoint
    introspection_endpoint = args.introspection_endpoint or endpoint(sts_issuer, "introspect")
    revocation_endpoint = args.revocation_endpoint or endpoint(sts_issuer, "revoke")
    mismatch_htu = args.dpop_mismatch_htu or endpoint(sts_issuer, "wrong-token-endpoint")

    files = GeneratedFiles(
        actor_bearer=out_dir / "actor-bearer.jwt",
        actor_dpop=out_dir / "actor-dpop.jwt",
        actor_dpop_replay=out_dir / "actor-dpop-replay.jwt",
        actor_dpop_mismatch=out_dir / "actor-dpop-mismatch.jwt",
        actor_invalid_target=out_dir / "actor-invalid-target.jwt",
        client_token=out_dir / "client-token.jwt",
        client_dpop=out_dir / "client-dpop.jwt",
        client_dpop_replay=out_dir / "client-dpop-replay.jwt",
        client_dpop_mismatch=out_dir / "client-dpop-mismatch.jwt",
        client_invalid_target=out_dir / "client-invalid-target.jwt",
        client_introspect=out_dir / "client-introspect.jwt",
        client_revoke=out_dir / "client-revoke.jwt",
        client_introspect_after=out_dir / "client-introspect-after-revoke.jwt",
        dpop_proof=out_dir / "dpop-proof.jwt",
        dpop_mismatch_proof=out_dir / "dpop-wrong-htu.jwt",
        env_file=out_dir / "live-okta-inputs.env",
    )

    actor_paths = [
        files.actor_bearer,
        files.actor_dpop,
        files.actor_dpop_replay,
        files.actor_dpop_mismatch,
        files.actor_invalid_target,
    ]
    for path in actor_paths:
        write_secret(
            path,
            actor_assertion(
                private_key,
                actor_id=args.actor_id,
                kid=actor_kid,
                audience=sts_issuer,
                subject_token=subject_token,
                now=now,
                ttl_seconds=args.ttl_seconds,
            ),
        )

    client_audiences = {
        files.client_token: token_endpoint,
        files.client_dpop: token_endpoint,
        files.client_dpop_replay: token_endpoint,
        files.client_dpop_mismatch: token_endpoint,
        files.client_invalid_target: token_endpoint,
        files.client_introspect: introspection_endpoint,
        files.client_revoke: revocation_endpoint,
        files.client_introspect_after: introspection_endpoint,
    }
    for path, audience in client_audiences.items():
        write_secret(
            path,
            client_assertion(
                private_key,
                client_id=client_id,
                kid=client_kid,
                audience=audience,
                now=now,
                ttl_seconds=args.ttl_seconds,
            ),
        )

    write_secret(files.dpop_proof, dpop_proof(htm="POST", htu=token_endpoint, now=now))
    write_secret(files.dpop_mismatch_proof, dpop_proof(htm="POST", htu=mismatch_htu, now=now))

    env_lines = [
        f'export MINT_STS_LIVE_SUBJECT_TOKEN_FILE="{args.subject_token_file}"',
        f'export MINT_STS_LIVE_ACTOR_TOKEN_FILE="{files.actor_bearer}"',
        f'export MINT_STS_LIVE_CLIENT_ASSERTION_FILE="{files.client_token}"',
        f'export MINT_STS_LIVE_DPOP_ACTOR_TOKEN_FILE="{files.actor_dpop}"',
        f'export MINT_STS_LIVE_DPOP_CLIENT_ASSERTION_FILE="{files.client_dpop}"',
        f'export MINT_STS_LIVE_DPOP_REPLAY_ACTOR_TOKEN_FILE="{files.actor_dpop_replay}"',
        f'export MINT_STS_LIVE_DPOP_REPLAY_CLIENT_ASSERTION_FILE="{files.client_dpop_replay}"',
        f'export MINT_STS_LIVE_DPOP_MISMATCH_ACTOR_TOKEN_FILE="{files.actor_dpop_mismatch}"',
        f'export MINT_STS_LIVE_DPOP_MISMATCH_CLIENT_ASSERTION_FILE="{files.client_dpop_mismatch}"',
        f'export MINT_STS_LIVE_INVALID_TARGET_ACTOR_TOKEN_FILE="{files.actor_invalid_target}"',
        f'export MINT_STS_LIVE_INVALID_TARGET_CLIENT_ASSERTION_FILE="{files.client_invalid_target}"',
        f'export MINT_STS_LIVE_DPOP_PROOF_FILE="{files.dpop_proof}"',
        f'export MINT_STS_LIVE_DPOP_MISMATCH_PROOF_FILE="{files.dpop_mismatch_proof}"',
        f'export MINT_STS_LIVE_INTROSPECT_CLIENT_ASSERTION_FILE="{files.client_introspect}"',
        f'export MINT_STS_LIVE_REVOKE_CLIENT_ASSERTION_FILE="{files.client_revoke}"',
        f'export MINT_STS_LIVE_INTROSPECT_AFTER_REVOKE_CLIENT_ASSERTION_FILE="{files.client_introspect_after}"',
    ]
    write_secret(files.env_file, "\n".join(env_lines) + "\n")

    evidence = {
        "generated_at_epoch": now,
        "ttl_seconds": args.ttl_seconds,
        "out_dir": str(out_dir),
        "subject_token_sha256_prefix": sha256_prefix(subject_token),
        "actor_id": args.actor_id,
        "actor_kid": actor_kid,
        "client_id": client_id,
        "client_kid": client_kid,
        "sts_issuer": sts_issuer,
        "token_endpoint": token_endpoint,
        "introspection_endpoint": introspection_endpoint,
        "revocation_endpoint": revocation_endpoint,
        "actor_public_jwk_sha256_prefix": sha256_prefix(
            json.dumps(rsa_public_jwk(private_key, actor_kid), sort_keys=True)
        ),
        "dpop_proof_sha256_prefix": sha256_prefix(files.dpop_proof.read_text(encoding="utf-8")),
        "dpop_mismatch_proof_sha256_prefix": sha256_prefix(
            files.dpop_mismatch_proof.read_text(encoding="utf-8")
        ),
        "env_file": str(files.env_file),
    }
    return files, evidence


def decode_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    header_b64, claims_b64, _ = token.split(".")
    header = json.loads(b64u_decode(header_b64))
    claims = json.loads(b64u_decode(claims_b64))
    return header, claims


def make_self_test_key(path: Path) -> rsa.RSAPrivateKey:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private_key.private_numbers()
    jwk = {
        "kty": "RSA",
        "kid": "chat-mcp-key-1",
        "use": "sig",
        "alg": "RS256",
        "n": int_to_b64u(numbers.public_numbers.n),
        "e": int_to_b64u(numbers.public_numbers.e),
        "d": int_to_b64u(numbers.d),
        "p": int_to_b64u(numbers.p),
        "q": int_to_b64u(numbers.q),
        "dp": int_to_b64u(numbers.dmp1),
        "dq": int_to_b64u(numbers.dmq1),
        "qi": int_to_b64u(numbers.iqmp),
    }
    write_secret(path, json.dumps(jwk, sort_keys=True))
    return private_key


def verify_rs256(public_key: rsa.RSAPublicKey, token: str) -> None:
    header_b64, claims_b64, signature_b64 = token.split(".")
    public_key.verify(
        b64u_decode(signature_b64),
        f"{header_b64}.{claims_b64}".encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )


def run_self_test() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="mint-sts-live-inputs-self-test-"))
    try:
        private_jwk = workdir / "actor-private.json"
        private_key = make_self_test_key(private_jwk)
        subject_token = workdir / "subject.jwt"
        write_secret(subject_token, "self-test-subject-token")
        out_dir = workdir / "out"
        args = argparse.Namespace(
            out_dir=out_dir,
            subject_token_file=subject_token,
            actor_private_jwk=private_jwk,
            actor_id="chat-mcp",
            actor_kid=None,
            client_id="chat-mcp",
            client_kid=None,
            sts_issuer="http://127.0.0.1:8888",
            token_endpoint="http://127.0.0.1:8888/token",
            introspection_endpoint=None,
            revocation_endpoint=None,
            dpop_mismatch_htu=None,
            ttl_seconds=300,
        )
        files, evidence = generate(args)
        public_key = private_key.public_key()
        for path in [files.actor_bearer, files.client_token, files.client_introspect]:
            verify_rs256(public_key, path.read_text(encoding="utf-8"))

        _, actor_claims = decode_jwt(files.actor_bearer.read_text(encoding="utf-8"))
        if actor_claims["sub_tok_hash"] != b64u(hashlib.sha256(b"self-test-subject-token").digest()):
            raise SystemExit("self-test actor sub_tok_hash mismatch")
        _, client_claims = decode_jwt(files.client_introspect.read_text(encoding="utf-8"))
        if client_claims["aud"] != "http://127.0.0.1:8888/introspect":
            raise SystemExit("self-test client assertion audience mismatch")

        dpop_header, dpop_claims = decode_jwt(files.dpop_proof.read_text(encoding="utf-8"))
        if dpop_header.get("typ") != "dpop+jwt" or "jwk" not in dpop_header:
            raise SystemExit("self-test DPoP header shape mismatch")
        if any(name in dpop_header["jwk"] for name in ("d", "p", "q", "dp", "dq", "qi", "k")):
            raise SystemExit("self-test DPoP public JWK leaked private material")
        if dpop_claims["htu"] != "http://127.0.0.1:8888/token":
            raise SystemExit("self-test DPoP htu mismatch")

        print(json.dumps({"live_input_generator_self_test": "pass", **evidence}, sort_keys=True))
        return 0
    except InvalidSignature as error:
        raise SystemExit("self-test generated an invalid RS256 signature") from error
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run deterministic shape checks")
    parser.add_argument("--out-dir", type=Path, help="0700 output directory for generated files")
    parser.add_argument("--subject-token-file", type=Path, help="real subject token file")
    parser.add_argument("--actor-private-jwk", type=Path, help="RSA private JWK for actor/client")
    parser.add_argument("--actor-id", default="chat-mcp", help="actor assertion iss/sub")
    parser.add_argument("--actor-kid", help="actor assertion signing kid")
    parser.add_argument("--client-id", help="client assertion iss/sub; defaults to actor id")
    parser.add_argument("--client-kid", help="client assertion signing kid")
    parser.add_argument("--sts-issuer", help="Mint STS issuer, also actor assertion aud")
    parser.add_argument("--token-endpoint", help="exact STS token endpoint and DPoP htu")
    parser.add_argument("--introspection-endpoint", help="exact introspection endpoint")
    parser.add_argument("--revocation-endpoint", help="exact revocation endpoint")
    parser.add_argument("--dpop-mismatch-htu", help="wrong htu for negative DPoP proof")
    parser.add_argument("--ttl-seconds", type=int, default=300, help="assertion lifetime, max 600")
    args = parser.parse_args()
    if args.self_test:
        return args

    required = [
        "out_dir",
        "subject_token_file",
        "actor_private_jwk",
        "sts_issuer",
        "token_endpoint",
    ]
    missing = [name for name in required if getattr(args, name) is None]
    if missing:
        parser.error("missing required arguments: " + ", ".join(f"--{m.replace('_', '-')}" for m in missing))
    return args


def main() -> int:
    args = parse_args()
    if args.self_test:
        return run_self_test()
    _, evidence = generate(args)
    print(json.dumps(evidence, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
