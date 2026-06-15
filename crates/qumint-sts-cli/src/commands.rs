#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use sts_dpop::DpopHolderKey;
use sts_jose::{
    JoseSigner, JwksDocument, MlDsaAlgorithm, MlDsaJoseSigner,
    verify_claims_against_jwks_with_header,
};

use crate::exchange::{
    atomic_write_json, atomic_write_json_if_allowed, atomic_write_text, write_new_secret_text,
    write_secret_text,
};
use crate::keys::{
    InspectMode, RotationLock, inspect_public_keys, load_current_pqc_signing_key,
    load_existing_overlap, normalize_jwks_value, render_inspection,
};
use crate::util::{sanitize, sanitize_oauth_text, sanitize_path, sha256_hex_prefix};
use crate::{
    CliError, DEFAULT_STS_SIGNING_ALG, DpopKeyGenerateArgs, PqcKeyGenerateArgs, PqcKeyRotateArgs,
    SmokeArgs,
};

pub(crate) async fn run_smoke(args: SmokeArgs) -> Result<String, CliError> {
    if !args.allow_network && std::env::var_os("IDP_JWKS_FILE").is_none() {
        return Err(CliError::usage(
            "offline smoke requires IDP_JWKS_FILE; pass --allow-network to allow live IdP JWKS retrieval",
        ));
    }
    sts_http::bootstrap_check_from_env().await?;
    let network = if args.allow_network { "allowed" } else { "disabled" };
    Ok(format!("smoke_status=ok\nnetwork={network}\n"))
}

pub(crate) fn generate_dpop_key(args: DpopKeyGenerateArgs) -> Result<String, CliError> {
    let generated = DpopHolderKey::generate_private_jwk()
        .map_err(|err| CliError::runtime(format!("failed to generate DPoP holder key: {err}")))?;
    write_new_secret_text(&args.out, &generated.private_jwk_json, 0o600)?;
    Ok(format!(
        "dpop_key_status=generated\nprivate_key_file={}\nprivate_key_mode=0600\nalg=ES256\ncrv=P-256\njkt_sha256_prefix={}\n",
        sanitize_path(&args.out),
        sha256_hex_prefix(&generated.public_jkt),
    ))
}

pub(crate) fn run_pqc_preflight() -> Result<String, CliError> {
    let selected_alg = std::env::var("STS_SIGNING_ALG")
        .ok()
        .map(|value| sanitize(value.trim()))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| format!("{DEFAULT_STS_SIGNING_ALG}(default)"));
    let mut lines = vec![
        "pqc_preflight_status=ok".to_string(),
        format!("selected_sts_signing_alg={selected_alg}"),
    ];

    match sts_jose::openssl_version_text() {
        Some(version) => {
            lines.push("pqc_openssl_feature_enabled=true".to_string());
            lines.push(format!("openssl_version={}", sanitize(&version)));
        }
        None => {
            lines.push("pqc_openssl_feature_enabled=false".to_string());
            lines.push("openssl_version=not_compiled".to_string());
            lines.push("mldsa_sign_verify=not_compiled".to_string());
            lines.push(String::new());
            return Ok(lines.join("\n"));
        }
    }

    #[cfg(feature = "pqc-openssl-unstable")]
    {
        for (algorithm, seed) in [
            (MlDsaAlgorithm::MlDsa44, [44_u8; 32]),
            (MlDsaAlgorithm::MlDsa65, [65_u8; 32]),
            (MlDsaAlgorithm::MlDsa87, [87_u8; 32]),
        ] {
            let result = (|| -> Result<(), String> {
                let signer = MlDsaJoseSigner::from_seed_for_tests(algorithm, seed, "pqc-preflight")
                    .map_err(|err| sanitize_oauth_text(&err.to_string()))?;
                let token = signer
                    .sign_json_claims(&serde_json::json!({
                        "iss": "urn:qumint-sts:pqc-preflight",
                        "sub": "preflight",
                        "aud": "urn:qumint-sts:pqc-preflight",
                        "iat": 1,
                        "exp": 2
                    }))
                    .map_err(|err| sanitize_oauth_text(&err.to_string()))?;
                verify_claims_against_jwks_with_header::<serde_json::Value>(
                    &token,
                    &signer.public_jwks(),
                )
                .map_err(|err| sanitize_oauth_text(&err.to_string()))?;
                Ok(())
            })();
            match result {
                Ok(()) => lines.push(format!("{}_sign_verify=ok", algorithm.jose_alg())),
                Err(err) => {
                    lines.push(format!("{}_sign_verify=fail", algorithm.jose_alg()));
                    return Err(CliError::runtime(format!(
                        "PQC preflight failed for {}: {err}",
                        algorithm.jose_alg()
                    )));
                }
            }
        }
    }

    lines.push(String::new());
    Ok(lines.join("\n"))
}

#[cfg(feature = "pqc-openssl-unstable")]
fn parse_mldsa_algorithm(value: &str) -> Result<MlDsaAlgorithm, CliError> {
    MlDsaAlgorithm::from_jose_alg(value)
        .or_else(|| MlDsaAlgorithm::from_selector(value))
        .ok_or_else(|| CliError::usage("PQC algorithm must be ML-DSA-44, ML-DSA-65, or ML-DSA-87"))
}

pub(crate) fn generate_pqc_key(args: PqcKeyGenerateArgs) -> Result<String, CliError> {
    #[cfg(not(feature = "pqc-openssl-unstable"))]
    {
        let _ = args;
        Err(CliError::runtime("pqc key generate requires the pqc-openssl-unstable feature"))
    }

    #[cfg(feature = "pqc-openssl-unstable")]
    {
        let algorithm = parse_mldsa_algorithm(&args.alg)?;
        let generated = MlDsaJoseSigner::generate_private_jwk(algorithm, args.kid.as_deref())
            .map_err(|err| CliError::runtime(format!("failed to generate ML-DSA key: {err}")))?;
        write_secret_text(&args.out, &generated.private_jwk_json, 0o600, args.force)?;
        if let Some(path) = &args.public_jwks_out {
            atomic_write_json_if_allowed(
                path,
                &JwksDocument::new(vec![generated.public_jwk.clone()]),
                0o644,
                args.force,
            )?;
        }
        Ok(format!(
            "pqc_key_status=generated\nprivate_key_file={}\nprivate_key_mode=0600\nalg={}\nkty=AKP\nkid={}\npublic_key_sha256_prefix={}\npublic_jwks_file={}\n",
            sanitize_path(&args.out),
            generated.public_jwk.alg,
            sanitize(&generated.public_jwk.kid),
            crate::keys::akp_public_sha256_prefix(&generated.public_jwk)?,
            args.public_jwks_out
                .as_deref()
                .map(sanitize_path)
                .unwrap_or_else(|| "(not-written)".to_string()),
        ))
    }
}

pub(crate) fn inspect_pqc_key(path: &Path) -> Result<String, CliError> {
    let raw = fs::read_to_string(path).map_err(|err| {
        CliError::runtime(format!("failed to read PQC key file {}: {err}", sanitize_path(path)))
    })?;
    let value: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|err| CliError::usage(format!("PQC key file is invalid JSON: {err}")))?;
    if value.get("priv").is_some() {
        return inspect_pqc_private_key(&raw);
    }
    let keys = normalize_jwks_value(&value)?;
    let inspected = inspect_public_keys(&keys)?;
    Ok(render_inspection(&inspected, InspectMode::Jwks))
}

fn inspect_pqc_private_key(raw: &str) -> Result<String, CliError> {
    #[cfg(not(feature = "pqc-openssl-unstable"))]
    {
        let _ = raw;
        Err(CliError::runtime(
            "pqc key inspect for private AKP JWK requires the pqc-openssl-unstable feature",
        ))
    }

    #[cfg(feature = "pqc-openssl-unstable")]
    {
        let value: serde_json::Value = serde_json::from_str(raw)
            .map_err(|err| CliError::usage(format!("PQC private key JSON is invalid: {err}")))?;
        let alg = value
            .get("alg")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| CliError::usage("PQC private key missing alg"))?;
        let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
            &sts_jose::BackendSelection::parse(alg),
            raw,
            "",
        )
        .map_err(|err| CliError::usage(format!("PQC private key is invalid: {err}")))?;
        let public = signer.public_jwks().keys[0].clone();
        Ok(format!(
            "pqc_key_status=private-valid\nalg={}\nkty=AKP\nkid={}\npublic_key_bytes={}\npublic_key_sha256_prefix={}\nprivate_material=redacted\n",
            public.alg,
            sanitize(&public.kid),
            crate::keys::akp_public_bytes(&public)?,
            crate::keys::akp_public_sha256_prefix(&public)?,
        ))
    }
}

pub(crate) fn rotate_pqc_key(args: PqcKeyRotateArgs) -> Result<String, CliError> {
    #[cfg(not(feature = "pqc-openssl-unstable"))]
    {
        let _ = args;
        Err(CliError::runtime("pqc key rotate requires the pqc-openssl-unstable feature"))
    }

    #[cfg(feature = "pqc-openssl-unstable")]
    {
        let current = load_current_pqc_signing_key(&args.key_file)?;
        let overlap = load_existing_overlap(&args.extra_jwks_file)?;
        if args.dry_run {
            return Ok(format!(
                "pqc_rotate_status=dry_run\ncurrent_kid={}\ncurrent_alg={}\nwould_stage_kid={}\nwould_overlap_keys={}\nprivate_key_file={}\noverlap_jwks_file={}\nrestart_required=true\n",
                sanitize(&current.kid),
                current.alg,
                sanitize(&current.kid),
                overlap.iter().filter(|key| key.kid != current.kid).count() + 1,
                sanitize_path(&args.key_file),
                sanitize_path(&args.extra_jwks_file),
            ));
        }

        let _lock = RotationLock::acquire(&args.key_file)?;
        let algorithm = parse_mldsa_algorithm(&current.alg)?;
        let generated = MlDsaJoseSigner::generate_private_jwk(algorithm, args.kid.as_deref())
            .map_err(|err| {
                CliError::runtime(format!("failed to generate replacement ML-DSA key: {err}"))
            })?;
        let mut retained = vec![current.clone()];
        for key in overlap {
            if key.kid != current.kid && key.kid != generated.public_jwk.kid {
                retained.push(key);
            }
        }
        atomic_write_json(&args.extra_jwks_file, &JwksDocument::new(retained), 0o644)?;
        atomic_write_text(&args.key_file, &generated.private_jwk_json, 0o600)?;
        Ok(format!(
            "pqc_rotate_status=rotated\nold_kid={}\nnew_kid={}\nalg={}\nprivate_key_file={}\nprivate_key_mode=0600\noverlap_jwks_file={}\nrestart_required=true\n",
            sanitize(&current.kid),
            sanitize(&generated.public_jwk.kid),
            generated.public_jwk.alg,
            sanitize_path(&args.key_file),
            sanitize_path(&args.extra_jwks_file),
        ))
    }
}

pub(crate) fn render_canary_config_status_from_env() -> String {
    let present = |key: &str| std::env::var_os(key).is_some_and(|value| !value.is_empty());
    render_canary_config_status(present)
}

pub(crate) fn render_canary_config_status<F>(present: F) -> String
where
    F: Fn(&str) -> bool,
{
    let mut missing = Vec::new();
    for name in [
        "CANARY_STS_BASE_URL",
        "CANARY_IDP_ISSUER",
        "CANARY_EXPECTED_SUBJECT_AUD",
        "CANARY_TARGET_AUDIENCE",
        "CANARY_TARGET_SCOPE",
        "CANARY_ACTOR_ID",
    ] {
        if !present(name) {
            missing.push(name.to_string());
        }
    }
    if !present("CANARY_SUBJECT_TOKEN") && !present("CANARY_SUBJECT_TOKEN_FILE") {
        missing.push("CANARY_SUBJECT_TOKEN or CANARY_SUBJECT_TOKEN_FILE".to_string());
    }
    if !present("CANARY_ACTOR_PRIVATE_JWK") && !present("CANARY_ACTOR_PRIVATE_JWK_FILE") {
        missing.push("CANARY_ACTOR_PRIVATE_JWK or CANARY_ACTOR_PRIVATE_JWK_FILE".to_string());
    }

    if missing.is_empty() {
        "canary_status=configured\nnetwork=disabled\n".to_string()
    } else {
        format!("canary_status=not_configured\nmissing={}\n", missing.join(","))
    }
}
