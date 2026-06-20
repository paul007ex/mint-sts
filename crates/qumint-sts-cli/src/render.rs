use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sts_jose::{JwksDocument, PublicJwk};

use crate::CliError;
use crate::util::{display_json_scalar, sanitize, sha256_hex_prefix};

mod exchange;
mod verify;

pub(crate) use exchange::{render_exchange_error, render_exchange_success};
pub(crate) use verify::{
    load_jwks_for_verification, render_token_verify_map_lines, token_verify_safe_map,
};

pub(crate) fn parse_exchange_jwks_document(
    raw: &str,
    label: &str,
) -> Result<JwksDocument, CliError> {
    let value: serde_json::Value = serde_json::from_str(raw)
        .map_err(|err| CliError::usage(format!("{label} is invalid JSON: {err}")))?;
    let keys = crate::keys::normalize_jwks_value(&value)?;
    crate::keys::inspect_public_keys(&keys)?;

    let mut public_keys = Vec::with_capacity(keys.len());
    for (index, key) in keys.into_iter().enumerate() {
        let jwk: PublicJwk = serde_json::from_value(serde_json::Value::Object(key.clone()))
            .map_err(|err| {
                CliError::usage(format!("{label} key[{index}] is not a public JWK: {err}"))
            })?;
        if jwk.kid.is_empty() {
            return Err(CliError::usage(format!(
                "{label} key[{index}] missing required member kid"
            )));
        }
        public_keys.push(jwk);
    }
    Ok(JwksDocument::new(public_keys))
}

fn decode_compact_jwt(
    token: &str,
) -> Result<Option<(serde_json::Value, serde_json::Value)>, CliError> {
    let parts = token.split('.').collect::<Vec<_>>();
    if parts.len() != 3 {
        return Ok(None);
    }
    let header = decode_compact_jwt_json_part(parts[0], "JWT header")?;
    let payload = decode_compact_jwt_json_part(parts[1], "JWT payload")?;
    Ok(Some((header, payload)))
}

fn decode_compact_jwt_json_part(part: &str, label: &str) -> Result<serde_json::Value, CliError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| CliError::runtime(format!("minted {label} is not valid base64url")))?;
    serde_json::from_slice(&bytes)
        .map_err(|err| CliError::runtime(format!("minted {label} is not JSON: {err}")))
}

fn safe_claims_summary(claims: &serde_json::Value) -> serde_json::Value {
    let mut safe = serde_json::Map::new();
    insert_safe_string_claim(&mut safe, claims, "iss");
    insert_safe_audience_claim(&mut safe, claims);
    insert_safe_string_claim(&mut safe, claims, "scope");
    insert_safe_string_claim(&mut safe, claims, "client_id");
    if let Some(sub) = claims.get("sub").and_then(serde_json::Value::as_str) {
        safe.insert("sub_sha256_prefix".to_string(), serde_json::json!(sha256_hex_prefix(sub)));
    }
    if let Some(jti) = claims.get("jti").and_then(serde_json::Value::as_str) {
        safe.insert("jti_sha256_prefix".to_string(), serde_json::json!(sha256_hex_prefix(jti)));
    }
    if let Some(act_sub) =
        claims.get("act").and_then(|act| act.get("sub")).and_then(serde_json::Value::as_str)
    {
        safe.insert("act_sub".to_string(), serde_json::json!(sanitize(act_sub)));
    }
    if let Some(jkt) =
        claims.get("cnf").and_then(|cnf| cnf.get("jkt")).and_then(serde_json::Value::as_str)
    {
        safe.insert("cnf_jkt_sha256_prefix".to_string(), serde_json::json!(sha256_hex_prefix(jkt)));
    }
    for name in ["iat", "exp"] {
        if let Some(value) = claims.get(name).and_then(serde_json::Value::as_i64) {
            safe.insert(name.to_string(), serde_json::json!(value));
        }
    }
    serde_json::Value::Object(safe)
}

fn insert_safe_string_claim(
    safe: &mut serde_json::Map<String, serde_json::Value>,
    claims: &serde_json::Value,
    name: &str,
) {
    if let Some(value) = claims.get(name).and_then(serde_json::Value::as_str) {
        safe.insert(name.to_string(), serde_json::json!(sanitize(value)));
    }
}

fn insert_safe_audience_claim(
    safe: &mut serde_json::Map<String, serde_json::Value>,
    claims: &serde_json::Value,
) {
    match claims.get("aud") {
        Some(serde_json::Value::String(value)) => {
            safe.insert("aud".to_string(), serde_json::json!(sanitize(value)));
        }
        Some(serde_json::Value::Array(values)) => {
            let audiences = values
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(sanitize)
                .collect::<Vec<_>>();
            safe.insert("aud".to_string(), serde_json::json!(audiences));
        }
        _ => {}
    }
}

fn render_exchange_map_lines(
    safe: &serde_json::Map<String, serde_json::Value>,
    raw_access_token: Option<&str>,
) -> String {
    let mut output = String::new();
    for name in [
        "exchange_status",
        "http_status",
        "error",
        "error_description",
        "token_type",
        "issued_token_type",
        "scope",
        "expires_in",
        "access_token_sha256_prefix",
        "jwt_signature_verified",
        "jwt_verification_source",
        "jwt_header_alg",
        "jwt_header_kid",
        "jwt_header_typ",
        "dpop_cnf_jkt_matches_holder",
        "dpop_holder_jkt_sha256_prefix",
    ] {
        if let Some(value) = safe.get(name) {
            output.push_str(&format!("{name}={}\n", display_json_scalar(value)));
        }
    }
    if let Some(serde_json::Value::Object(claims)) = safe.get("claims") {
        for name in [
            "iss",
            "aud",
            "scope",
            "client_id",
            "sub_sha256_prefix",
            "jti_sha256_prefix",
            "act_sub",
            "cnf_jkt_sha256_prefix",
            "iat",
            "exp",
        ] {
            if let Some(value) = claims.get(name) {
                output.push_str(&format!("claims.{name}={}\n", display_json_scalar(value)));
            }
        }
    }
    if let Some(token) = raw_access_token {
        output.push_str(&format!("access_token={token}\n"));
    }
    output
}
