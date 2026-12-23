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
    let value = if let Some(file) = &config.idp_jwks_file {
        read_jwks_value(file, "IdP JWKS", config.allow_insecure_jwks, None)?
    } else {
        resolve_idp_jwks_value(&config.idp_issuer, config.idp_jwks_uri.as_deref()).await?
    };
    normalize_public_jwks_value(value, "IdP JWKS", Some(&config.subject_token_signing_algs))
}

pub fn load_public_jwks_file(
    path: &Path,
    label: &str,
    allow_insecure_writable: bool,
    expected_sha256: Option<&str>,
) -> Result<JwksDocument, BootstrapError> {
    let value = read_jwks_value(path, label, allow_insecure_writable, expected_sha256)?;
    normalize_public_jwks_value(value, label, None)
}

fn read_jwks_value(
    path: &Path,
    label: &str,
    allow_insecure_writable: bool,
    expected_sha256: Option<&str>,
) -> Result<serde_json::Value, BootstrapError> {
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
    serde_json::from_str(&raw).map_err(|err| BootstrapError::InvalidJwks {
        label: label.to_string(),
        message: format!("file is not valid JSON: {err}"),
    })
}

// Providers can publish encryption keys and other signing profiles alongside usable keys.
// Filter before decoding so an unrelated key need not fit our signing-key schema.
fn subject_key_candidate(key: &serde_json::Value, allowed: &[String]) -> bool {
    key.get("use").is_none_or(|usage| usage == "sig")
        && key.get("alg").is_none_or(|alg| allowed.iter().any(|candidate| alg == candidate))
        && key.get("key_ops").is_none_or(
            |ops| matches!(ops.as_array().map(Vec::as_slice), Some([op]) if op == "verify"),
        )
}

fn normalize_public_jwks_value(
    value: serde_json::Value,
    label: &str,
    subject_algs: Option<&[String]>,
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
    let mut subject_kids = BTreeSet::new();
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
        // Reject private material even on keys we will never select.
        if subject_algs.is_some_and(|allowed| !subject_key_candidate(&key, allowed)) {
            continue;
        }
        let jwk: PublicJwk =
            serde_json::from_value(key).map_err(|err| BootstrapError::InvalidJwks {
                label: label.to_string(),
                message: format!("invalid public JWK: {err}"),
            })?;
        if let Some(allowed) = subject_algs {
            // PublicJwk defaults a missing alg to RS256. It must still be allowed.
            if !allowed.contains(&jwk.alg) {
                continue;
            }
            if jwk.kid.trim().is_empty() || !subject_kids.insert(jwk.kid.clone()) {
                return Err(BootstrapError::InvalidJwks {
                    label: label.to_owned(),
                    message: "empty or duplicate signing key ID".into(),
                });
            }
        }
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
    if public_keys.is_empty() {
        return Err(BootstrapError::InvalidJwks {
            label: label.to_owned(),
            message: "no eligible public signing keys found".into(),
        });
    }
    Ok(JwksDocument::new(public_keys))
}
