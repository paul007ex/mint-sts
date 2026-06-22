#!/usr/bin/env python3
"""Validate Docker build-profile boundaries."""

from __future__ import annotations

from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
DOCKERFILE = REPO / "Dockerfile"
DOCKER_REAL_OKTA_E2E = REPO / "scripts" / "docker_real_okta_e2e.sh"


def fail(message: str) -> int:
    print(f"docker_profile_check=fail reason={message}")
    return 1


def main() -> int:
    lines = DOCKERFILE.read_text(encoding="utf-8").splitlines()
    text = "\n".join(lines)
    docker_real_okta_e2e = DOCKER_REAL_OKTA_E2E.read_text(encoding="utf-8")

    required = [
        "FROM builder-base AS builder",
        "FROM builder-base AS pqc-builder",
        "FROM runtime-base AS runtime-pqc",
        "FROM runtime-base AS runtime",
        "COPY --from=builder /src/target/release/mint-sts-cli /usr/local/bin/mint-sts-cli",
        "COPY --from=pqc-builder /src/target/release/mint-sts-cli /usr/local/bin/mint-sts-cli",
    ]
    for needle in required:
        if needle not in text:
            return fail(f"missing required Dockerfile profile line: {needle}")

    stage_lines: list[tuple[int, int, str]] = []
    offset = 0
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("FROM ") and " AS " in stripped:
            stage_lines.append((index, offset, stripped))
        offset += len(line) + 1

    if not stage_lines or stage_lines[-1][2] != "FROM runtime-base AS runtime":
        return fail("default Docker target must remain the lightweight runtime stage")

    stage_offsets = {stage: offset for _, offset, stage in stage_lines}
    pqc_builder_index = stage_offsets["FROM builder-base AS pqc-builder"]
    runtime_pqc_index = stage_offsets["FROM runtime-base AS runtime-pqc"]
    default_runtime_index = stage_offsets["FROM runtime-base AS runtime"]

    for marker in ("OPENSSL_35_VERSION", "OPENSSL_35_SHA256", "curl -fsSLO", "OPENSSL_DIR"):
        marker_index = text.find(marker)
        if marker_index == -1:
            return fail(f"missing PQC/OpenSSL marker: {marker}")
        if marker_index < pqc_builder_index:
            return fail(f"{marker} appears before the explicit pqc-builder stage")

    if "OPENSSL" in text[default_runtime_index:]:
        return fail("default runtime stage must not contain OpenSSL/PQC build configuration")

    if "pqc-builder" not in text[pqc_builder_index:runtime_pqc_index]:
        return fail("PQC build path must be isolated before runtime-pqc")

    if "COPY --from=pqc-builder" not in text[runtime_pqc_index:default_runtime_index]:
        return fail("runtime-pqc must copy the PQC-built binary")

    required_live_e2e_lines = [
        '-e "STS_SECRETS_DIR=/run/secrets/sts"',
        '-v "$MINT_STS_DOCKER_SECRET_DIR:/run/secrets/sts:ro"',
        '-e "STS_REPLAY_DIR=/var/lib/mint-sts/replay"',
        '-e "STS_REVOCATION_DIR=/var/lib/mint-sts/revoke"',
        '-v "$state_dir:/var/lib/mint-sts:rw"',
    ]
    for needle in required_live_e2e_lines:
        if needle not in docker_real_okta_e2e:
            return fail(f"missing Docker live E2E runtime contract line: {needle}")

    print("docker_profile_check=pass default=classical explicit_pqc_target=runtime-pqc")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
