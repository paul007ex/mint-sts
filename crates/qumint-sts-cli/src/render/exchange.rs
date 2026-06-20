use crate::render::{decode_compact_jwt, render_exchange_map_lines, safe_claims_summary};
use crate::util::{sanitize, sanitize_oauth_text, sha256_hex_prefix};
use crate::{CliError, ExchangeArgs, ExchangeOutputFormat};
use sts_jose::verify_claims_against_jwks_with_header;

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
    let (claims, verified_alg, verified_kid, verification_source): (
        Option<serde_json::Value>,
        Option<String>,
        Option<String>,
        String,
    ) = if let Some((jwks, source)) = jwks {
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
    if let Some(alg) = verified_alg.as_deref() {
        safe.insert("jwt_header_alg".to_string(), serde_json::json!(sanitize(alg)));
    }
    if let Some(kid) = verified_kid.as_deref() {
        safe.insert("jwt_header_kid".to_string(), serde_json::json!(sanitize(kid)));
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
