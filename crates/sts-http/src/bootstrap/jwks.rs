use super::*;

const PRIVATE_JWK_MEMBERS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

pub(super) fn published_jwks(
    config: &RuntimeConfig,
    signer: &dyn JoseSigner,
) -> Result<JwksDocument, BootstrapError> {
    let mut published = signer.public_jwks();
    if let Some(extra_file) = &config.obo_sts_extra_jwks_file {
        let extra =
            load_public_jwks_file(extra_file, "extra STS JWKS", config.allow_insecure_jwks, None)?;
        for key in extra.keys {
            if !published.keys.iter().any(|existing| existing.kid == key.kid) {
                published.keys.push(key);
            }
        }
    }
    Ok(published)
}

pub(super) async fn load_subject_jwks(
    config: &RuntimeConfig,
) -> Result<JwksDocument, BootstrapError> {
    if let Some(file) = &config.idp_jwks_file {
        return load_public_jwks_file(file, "IdP JWKS", config.allow_insecure_jwks, None);
    }
    resolve_idp_jwks(&config.idp_issuer, config.idp_jwks_uri.as_deref())
        .await
        .map_err(BootstrapError::from)
}

pub fn load_public_jwks_file(
    path: &Path,
    label: &str,
    allow_insecure_writable: bool,
    expected_sha256: Option<&str>,
) -> Result<JwksDocument, BootstrapError> {
    let raw = read_checked_file(path, label, allow_insecure_writable)?;
    // #156: enforce the configured integrity pin. Previously ACTOR_JWKS_SHA256 /
    // CLIENT_JWKS_SHA256 were parsed and stored but NEVER compared — a fail-open
    // control that advertised tamper-detection while doing nothing. Compute the
    // SHA-256 of the loaded bytes and fail closed on any mismatch.
    if let Some(expected) = expected_sha256 {
        let actual = hex_lower(&Sha256::digest(raw.as_bytes()));
        // Case-insensitive compare against the configured hex pin. Both sides are
        // public SHA-256 digests of a public JWKS file (not secret material), so a
        // plain comparison is appropriate — no constant-time requirement.
        let expected_norm = expected.trim().to_ascii_lowercase();
        if actual != expected_norm {
            return Err(BootstrapError::InvalidJwks {
                label: label.to_string(),
                message: format!(
                    "SHA-256 integrity pin mismatch: file does not match the configured pin \
                     (expected {expected_norm}, got {actual})"
                ),
            });
        }
    }
    let value: serde_json::Value =
        serde_json::from_str(&raw).map_err(|err| BootstrapError::InvalidJwks {
            label: label.to_string(),
            message: format!("file is not valid JSON: {err}"),
        })?;
    normalize_public_jwks_value(value, label)
}

fn normalize_public_jwks_value(
    value: serde_json::Value,
    label: &str,
) -> Result<JwksDocument, BootstrapError> {
    let keys = match value {
        serde_json::Value::Object(mut object) => match object.remove("keys") {
            Some(serde_json::Value::Array(keys)) => keys,
            Some(_) => {
                return Err(BootstrapError::InvalidJwks {
                    label: label.to_string(),
                    message: "keys must be an array".to_string(),
                });
            }
            None => vec![serde_json::Value::Object(object)],
        },
        _ => {
            return Err(BootstrapError::InvalidJwks {
                label: label.to_string(),
                message: "JWKS must be an object".to_string(),
            });
        }
    };
    if keys.is_empty() {
        return Err(BootstrapError::InvalidJwks {
            label: label.to_string(),
            message: "no public keys found".to_string(),
        });
    }

    let mut public_keys = Vec::with_capacity(keys.len());
    for key in keys {
        let Some(object) = key.as_object() else {
            return Err(BootstrapError::InvalidJwks {
                label: label.to_string(),
                message: "key entries must be objects".to_string(),
            });
        };
        let private_found: Vec<&str> = PRIVATE_JWK_MEMBERS
            .iter()
            .copied()
            .filter(|member| object.contains_key(*member))
            .collect();
        if !private_found.is_empty() {
            return Err(BootstrapError::InvalidJwks {
                label: label.to_string(),
                message: format!(
                    "key contains private JWK member(s) {}; public JWKS files must not contain private material",
                    private_found.join(",")
                ),
            });
        }
        let jwk: PublicJwk =
            serde_json::from_value(key).map_err(|err| BootstrapError::InvalidJwks {
                label: label.to_string(),
                message: format!("invalid public JWK: {err}"),
            })?;
        validate_public_jwk(&jwk).map_err(BootstrapError::from)?;
        if jwk.kty == "RSA" {
            let bits = rsa_public_key_bits_from_jwk(&jwk).map_err(BootstrapError::from)?;
            if bits < 2048 {
                return Err(BootstrapError::InvalidJwks {
                    label: label.to_string(),
                    message: "RSA public keys must be at least 2048 bits".to_string(),
                });
            }
        }
        public_keys.push(jwk);
    }
    Ok(JwksDocument::new(public_keys))
}
