use sts_jose::{JwksDocument, VerifiedJws};

use crate::CliError;
use crate::render::{parse_exchange_jwks_document, safe_claims_summary};
use crate::util::{
    display_json_scalar, sanitize, sanitize_oauth_text, sanitize_path, sha256_hex_prefix,
};

pub(crate) fn token_verify_safe_map(
    token: &str,
    source: &str,
    verified: &VerifiedJws<serde_json::Value>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut safe = serde_json::Map::new();
    safe.insert("token_verify_status".to_string(), serde_json::json!("ok"));
    safe.insert(
        "access_token_sha256_prefix".to_string(),
        serde_json::json!(sha256_hex_prefix(token)),
    );
    safe.insert("jwt_signature_verified".to_string(), serde_json::json!(true));
    safe.insert("jwt_verification_source".to_string(), serde_json::json!(source));
    safe.insert("jwt_header_alg".to_string(), serde_json::json!(sanitize(&verified.alg)));
    safe.insert("jwt_header_kid".to_string(), serde_json::json!(sanitize(&verified.kid)));
    safe.insert("claims".to_string(), safe_claims_summary(&verified.claims));
    safe
}

pub(crate) async fn load_jwks_for_verification(
    jwks_file: Option<&std::path::Path>,
    jwks_url: Option<&str>,
    client: &reqwest::Client,
) -> Result<(JwksDocument, String), CliError> {
    if let Some(path) = jwks_file {
        let raw = std::fs::read_to_string(path).map_err(|err| {
            CliError::runtime(format!("failed to read JWKS file {}: {err}", sanitize_path(path)))
        })?;
        return parse_exchange_jwks_document(&raw, "JWKS file")
            .map(|jwks| (jwks, "file".to_string()));
    }
    if let Some(url) = jwks_url {
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return Err(CliError::usage("JWKS URL must be an http or https URL"));
        }
        let response = client.get(url).send().await.map_err(|err| {
            CliError::runtime(format!(
                "failed to fetch JWKS URL: {}",
                sanitize_oauth_text(&err.to_string())
            ))
        })?;
        let status = response.status();
        let raw = response.text().await.map_err(|err| {
            CliError::runtime(format!(
                "failed to read JWKS response body: {}",
                sanitize_oauth_text(&err.to_string())
            ))
        })?;
        if !status.is_success() {
            return Err(CliError::runtime(format!(
                "JWKS URL fetch failed\nhttp_status={}",
                status.as_u16()
            )));
        }
        return parse_exchange_jwks_document(&raw, "JWKS URL")
            .map(|jwks| (jwks, "url".to_string()));
    }
    Err(CliError::usage("token verify requires --jwks-file or --jwks-url"))
}

pub(crate) fn render_token_verify_map_lines(
    safe: &serde_json::Map<String, serde_json::Value>,
) -> String {
    let mut output = String::new();
    for name in [
        "token_verify_status",
        "access_token_sha256_prefix",
        "jwt_signature_verified",
        "jwt_verification_source",
        "jwt_header_alg",
        "jwt_header_kid",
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
    output
}
