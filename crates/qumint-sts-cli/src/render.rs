use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sts_jose::{JwksDocument, PublicJwk, VerifiedJws, verify_claims_against_jwks_with_header};

use crate::util::{
    display_json_scalar, sanitize, sanitize_oauth_text, sanitize_path, sha256_hex_prefix,
};
use crate::{CliError, ExchangeArgs, ExchangeOutputFormat};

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

pub(crate) fn render_exchange_error(
    args: &ExchangeArgs,
    http_status: u16,
    body: &serde_json::Value,
) -> String {
    let oauth_error = body
        .get("error")
        .and_then(serde_json::Value::as_str)
        .map(sanitize_oauth_text)
        .unwrap_or_else(|| "oauth_error".to_string());
    let description =
        body.get("error_description").and_then(serde_json::Value::as_str).map(sanitize_oauth_text);

    let mut safe = serde_json::Map::new();
    safe.insert("exchange_status".to_string(), serde_json::json!("error"));
    safe.insert("http_status".to_string(), serde_json::json!(http_status));
    safe.insert("error".to_string(), serde_json::json!(oauth_error));
    if let Some(description) = description {
        safe.insert("error_description".to_string(), serde_json::json!(description));
    }

    match args.output {
        ExchangeOutputFormat::Redacted => render_exchange_map_lines(&safe, None),
        ExchangeOutputFormat::Claims | ExchangeOutputFormat::Json => {
            let mut output = serde_json::to_string_pretty(&serde_json::Value::Object(safe))
                .unwrap_or_else(|_| "{\"exchange_status\":\"error\"}".to_string());
            output.push('\n');
            output
        }
    }
}

pub(crate) async fn render_exchange_success(
    args: &ExchangeArgs,
    http_status: u16,
    body: serde_json::Value,
    expected_dpop_jkt: Option<&str>,
    client: &reqwest::Client,
) -> Result<String, CliError> {
    let access_token =
        body.get("access_token").and_then(serde_json::Value::as_str).ok_or_else(|| {
            CliError::runtime("exchange response missing access_token; refusing to print raw body")
        })?;
    let token_type = body
        .get("token_type")
        .and_then(serde_json::Value::as_str)
        .map(sanitize)
        .unwrap_or_else(|| "(absent)".to_string());
    let issued_token_type = body
        .get("issued_token_type")
        .and_then(serde_json::Value::as_str)
        .map(sanitize)
        .unwrap_or_else(|| "(absent)".to_string());

    let decoded = decode_compact_jwt(access_token)?;
    let jwks = crate::exchange::load_exchange_jwks(args, client).await?;
    let (claims, verified_alg, verified_kid, verification_source) =
        if let Some((jwks, source)) = jwks {
            let verified =
                verify_claims_against_jwks_with_header::<serde_json::Value>(access_token, &jwks)
                    .map_err(|err| {
                        CliError::runtime(format!(
                            "minted token verification failed: {}",
                            sanitize_oauth_text(&err.to_string())
                        ))
                    })?;
            (Some(verified.claims), Some(verified.alg), Some(verified.kid), source)
        } else {
            let claims = decoded.as_ref().map(|(_, payload)| payload.clone());
            (claims, None, None, "none".to_string())
        };

    let mut safe = serde_json::Map::new();
    safe.insert("exchange_status".to_string(), serde_json::json!("ok"));
    safe.insert("http_status".to_string(), serde_json::json!(http_status));
    safe.insert("token_type".to_string(), serde_json::json!(token_type));
    safe.insert("issued_token_type".to_string(), serde_json::json!(issued_token_type));
    safe.insert(
        "access_token_sha256_prefix".to_string(),
        serde_json::json!(sha256_hex_prefix(access_token)),
    );
    if let Some(scope) = body.get("scope").and_then(serde_json::Value::as_str) {
        safe.insert("scope".to_string(), serde_json::json!(sanitize(scope)));
    }
    if let Some(expires_in) = body.get("expires_in").and_then(serde_json::Value::as_i64) {
        safe.insert("expires_in".to_string(), serde_json::json!(expires_in));
    }

    let signature_verified = verification_source != "none";
    safe.insert("jwt_signature_verified".to_string(), serde_json::json!(signature_verified));
    safe.insert("jwt_verification_source".to_string(), serde_json::json!(verification_source));

    if let Some((header, _)) = &decoded {
        if verified_alg.is_none()
            && let Some(alg) = header.get("alg").and_then(serde_json::Value::as_str)
        {
            safe.insert("jwt_header_alg".to_string(), serde_json::json!(sanitize(alg)));
        }
        if verified_kid.is_none()
            && let Some(kid) = header.get("kid").and_then(serde_json::Value::as_str)
        {
            safe.insert("jwt_header_kid".to_string(), serde_json::json!(sanitize(kid)));
        }
        if let Some(typ) = header.get("typ").and_then(serde_json::Value::as_str) {
            safe.insert("jwt_header_typ".to_string(), serde_json::json!(sanitize(typ)));
        }
    }
    if let Some(alg) = verified_alg {
        safe.insert("jwt_header_alg".to_string(), serde_json::json!(sanitize(&alg)));
    }
    if let Some(kid) = verified_kid {
        safe.insert("jwt_header_kid".to_string(), serde_json::json!(sanitize(&kid)));
    }
    if let Some(expected_jkt) = expected_dpop_jkt {
        let claims = claims.as_ref().ok_or_else(|| {
            CliError::runtime("DPoP exchange response access_token is not a compact JWT")
        })?;
        let actual_jkt = claims
            .get("cnf")
            .and_then(|cnf| cnf.get("jkt"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                CliError::runtime("DPoP exchange response missing access_token cnf.jkt")
            })?;
        if actual_jkt != expected_jkt {
            return Err(CliError::runtime(
                "DPoP exchange response cnf.jkt does not match holder key",
            ));
        }
        safe.insert("dpop_cnf_jkt_matches_holder".to_string(), serde_json::json!(true));
        safe.insert(
            "dpop_holder_jkt_sha256_prefix".to_string(),
            serde_json::json!(sha256_hex_prefix(expected_jkt)),
        );
    }
    if let Some(claims) = claims {
        safe.insert("claims".to_string(), safe_claims_summary(&claims));
    }

    match args.output {
        ExchangeOutputFormat::Redacted => {
            let raw_token = args.print_token.then_some(access_token);
            Ok(render_exchange_map_lines(&safe, raw_token))
        }
        ExchangeOutputFormat::Claims => {
            if args.print_token {
                safe.insert("access_token".to_string(), serde_json::json!(access_token));
            }
            let fallback = serde_json::Value::Object(safe.clone());
            let mut output = serde_json::to_string_pretty(safe.get("claims").unwrap_or(&fallback))
                .unwrap_or_else(|_| "{}".to_string());
            output.push('\n');
            Ok(output)
        }
        ExchangeOutputFormat::Json => {
            if args.print_token {
                safe.insert("access_token".to_string(), serde_json::json!(access_token));
            }
            let mut output = serde_json::to_string_pretty(&serde_json::Value::Object(safe))
                .unwrap_or_else(|_| "{}".to_string());
            output.push('\n');
            Ok(output)
        }
    }
}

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
