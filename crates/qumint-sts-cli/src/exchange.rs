#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sts_dpop::{DpopHolderKey, DpopProofBuild, dpop_htu_for_request_uri, generate_dpop_jti};
use sts_jose::{JwksDocument, PublicJwk, verify_claims_against_jwks_with_header};

use crate::keys::{inspect_public_keys, normalize_jwks_value};
use crate::util::{
    display_json_scalar, sanitize, sanitize_oauth_text, sanitize_path, sha256_hex_prefix,
};
use crate::{
    CliError, ExchangeArgs, ExchangeOutputFormat, TOKEN_EXCHANGE_GRANT_TYPE, TokenVerifyArgs,
};

pub(crate) async fn verify_token(args: TokenVerifyArgs) -> Result<String, CliError> {
    let token = read_secret_file(&args.token_file, "token")?;
    let client = reqwest::Client::new();
    let (jwks, source) =
        load_jwks_for_verification(args.jwks_file.as_deref(), args.jwks_url.as_deref(), &client)
            .await?;
    let verified = verify_claims_against_jwks_with_header::<serde_json::Value>(&token, &jwks)
        .map_err(|err| {
            CliError::runtime(format!(
                "token verification failed: {}",
                sanitize_oauth_text(&err.to_string())
            ))
        })?;
    let mut safe = serde_json::Map::new();
    safe.insert("token_verify_status".to_string(), serde_json::json!("ok"));
    safe.insert(
        "access_token_sha256_prefix".to_string(),
        serde_json::json!(sha256_hex_prefix(&token)),
    );
    safe.insert("jwt_signature_verified".to_string(), serde_json::json!(true));
    safe.insert("jwt_verification_source".to_string(), serde_json::json!(source));
    safe.insert("jwt_header_alg".to_string(), serde_json::json!(sanitize(&verified.alg)));
    safe.insert("jwt_header_kid".to_string(), serde_json::json!(sanitize(&verified.kid)));
    safe.insert("claims".to_string(), safe_claims_summary(&verified.claims));

    match args.output {
        ExchangeOutputFormat::Redacted => Ok(render_token_verify_map_lines(&safe)),
        ExchangeOutputFormat::Claims => {
            let mut output = serde_json::to_string_pretty(
                safe.get("claims").unwrap_or(&serde_json::Value::Object(safe.clone())),
            )
            .unwrap_or_else(|_| "{}".to_string());
            output.push('\n');
            Ok(output)
        }
        ExchangeOutputFormat::Json => {
            let mut output = serde_json::to_string_pretty(&serde_json::Value::Object(safe))
                .unwrap_or_else(|_| "{}".to_string());
            output.push('\n');
            Ok(output)
        }
    }
}

struct ExchangeHttpRequest {
    token_endpoint: String,
    body: String,
    dpop_proof: Option<String>,
    dpop_jkt: Option<String>,
}

pub(crate) async fn run_exchange(args: ExchangeArgs) -> Result<String, CliError> {
    let request = build_exchange_http_request(&args)?;
    let client = reqwest::Client::new();
    let mut builder = client
        .post(&request.token_endpoint)
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded; charset=utf-8")
        .body(request.body);
    if let Some(proof) = &request.dpop_proof {
        builder = builder.header("DPoP", proof);
    }

    let response = builder.send().await.map_err(|err| {
        CliError::runtime(format!(
            "exchange request failed: {}",
            sanitize_oauth_text(&err.to_string())
        ))
    })?;
    let status = response.status();
    let response_text = response.text().await.map_err(|err| {
        CliError::runtime(format!(
            "failed to read exchange response body: {}",
            sanitize_oauth_text(&err.to_string())
        ))
    })?;
    let response_body: serde_json::Value = serde_json::from_str(&response_text).map_err(|err| {
        CliError::runtime(format!(
            "exchange response was not JSON\nhttp_status={}\nparse_error={}",
            status.as_u16(),
            sanitize_oauth_text(&err.to_string())
        ))
    })?;

    if !status.is_success() {
        return Err(CliError::runtime(render_exchange_error(
            &args,
            status.as_u16(),
            &response_body,
        )));
    }

    render_exchange_success(
        &args,
        status.as_u16(),
        response_body,
        request.dpop_jkt.as_deref(),
        &client,
    )
    .await
}

fn build_exchange_http_request(args: &ExchangeArgs) -> Result<ExchangeHttpRequest, CliError> {
    let token_endpoint = resolve_token_endpoint(args)?;
    let subject_token = read_secret_file(&args.subject_token_file, "subject token")?;
    let actor_token = args
        .actor_token_file
        .as_deref()
        .map(|path| read_secret_file(path, "actor token"))
        .transpose()?;
    let client_assertion = args
        .client_assertion_file
        .as_deref()
        .map(|path| read_secret_file(path, "client assertion"))
        .transpose()?;
    let dpop_proof = args
        .dpop_proof_file
        .as_deref()
        .map(|path| read_secret_file(path, "DPoP proof"))
        .transpose()?;
    let (dpop_proof, dpop_jkt) = if let Some(path) = &args.dpop_key_file {
        let raw = read_secret_file(path, "DPoP holder key")?;
        let key = DpopHolderKey::from_private_jwk(&raw)
            .map_err(|err| CliError::usage(format!("invalid DPoP holder key: {err}")))?;
        let htu = dpop_htu_for_request_uri(&token_endpoint)
            .map_err(|err| CliError::usage(format!("invalid DPoP token endpoint: {err}")))?;
        let proof = key
            .sign_proof(DpopProofBuild {
                htm: "POST".to_string(),
                htu,
                iat: unix_timestamp_now()?,
                jti: generate_dpop_jti(),
            })
            .map_err(|err| CliError::runtime(format!("failed to sign DPoP proof: {err}")))?;
        (Some(proof), Some(key.public_jkt().to_string()))
    } else {
        (dpop_proof, None)
    };

    let mut form = Vec::new();
    push_form_param(&mut form, "grant_type", TOKEN_EXCHANGE_GRANT_TYPE)?;
    push_form_param(&mut form, "subject_token", &subject_token)?;
    push_form_param(&mut form, "subject_token_type", &args.subject_token_type)?;
    if let Some(actor_token) = actor_token {
        push_form_param(&mut form, "actor_token", &actor_token)?;
        push_form_param(&mut form, "actor_token_type", &args.actor_token_type)?;
    }
    if let Some(client_assertion) = client_assertion {
        push_form_param(&mut form, "client_assertion", &client_assertion)?;
        push_form_param(&mut form, "client_assertion_type", &args.client_assertion_type)?;
    }
    if let Some(client_id) = &args.client_id {
        push_form_param(&mut form, "client_id", client_id)?;
    }
    for audience in &args.audience {
        push_form_param(&mut form, "audience", audience)?;
    }
    for resource in &args.resource {
        push_form_param(&mut form, "resource", resource)?;
    }
    if let Some(scope) = &args.scope {
        push_form_param(&mut form, "scope", scope)?;
    }
    if let Some(requested_token_type) = &args.requested_token_type {
        push_form_param(&mut form, "requested_token_type", requested_token_type)?;
    }

    let body = serde_urlencoded::to_string(&form)
        .map_err(|err| CliError::runtime(format!("failed to encode exchange form: {err}")))?;
    Ok(ExchangeHttpRequest { token_endpoint, body, dpop_proof, dpop_jkt })
}

pub(crate) fn resolve_token_endpoint(args: &ExchangeArgs) -> Result<String, CliError> {
    let endpoint = if let Some(token_endpoint) = &args.token_endpoint {
        token_endpoint.trim().to_string()
    } else if let Some(sts_url) = &args.sts_url {
        format!("{}/token", sts_url.trim().trim_end_matches('/'))
    } else {
        return Err(CliError::usage("exchange requires --sts-url or --token-endpoint"));
    };
    if endpoint.is_empty() {
        return Err(CliError::usage("exchange token endpoint must not be empty"));
    }
    if !endpoint.starts_with("https://") && !endpoint.starts_with("http://") {
        return Err(CliError::usage("exchange token endpoint must be an http or https URL"));
    }
    Ok(endpoint)
}

fn read_secret_file(path: &Path, label: &str) -> Result<String, CliError> {
    let raw = fs::read_to_string(path).map_err(|err| {
        CliError::runtime(format!("failed to read {label} file {}: {err}", sanitize_path(path)))
    })?;
    let value = raw.trim();
    if value.is_empty() {
        return Err(CliError::usage(format!("{label} file {} is empty", sanitize_path(path))));
    }
    Ok(value.to_string())
}

pub(crate) fn write_new_secret_text(path: &Path, value: &str, mode: u32) -> Result<(), CliError> {
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|err| {
            CliError::runtime(format!("failed to create directory {}: {err}", parent.display()))
        })?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(path).map_err(|err| {
        CliError::runtime(format!("failed to create secret file {}: {err}", sanitize_path(path)))
    })?;
    file.write_all(value.as_bytes()).and_then(|_| file.sync_all()).map_err(|err| {
        CliError::runtime(format!("failed to write secret file {}: {err}", sanitize_path(path)))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|err| {
            CliError::runtime(format!(
                "failed to set permissions on secret file {}: {err}",
                sanitize_path(path)
            ))
        })?;
    }
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) fn write_secret_text(
    path: &Path,
    value: &str,
    mode: u32,
    force: bool,
) -> Result<(), CliError> {
    if force {
        atomic_write_text(path, value, mode)
    } else {
        write_new_secret_text(path, value, mode)
    }
}

#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) fn atomic_write_json_if_allowed(
    path: &Path,
    value: &JwksDocument,
    mode: u32,
    force: bool,
) -> Result<(), CliError> {
    if !force && path.exists() {
        return Err(CliError::runtime(format!(
            "refusing to replace existing file {}; pass --force to overwrite",
            sanitize_path(path)
        )));
    }
    atomic_write_json(path, value, mode)
}

pub(crate) fn atomic_write_json(
    path: &Path,
    value: &JwksDocument,
    mode: u32,
) -> Result<(), CliError> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| CliError::runtime(format!("failed to encode {}: {err}", path.display())))?;
    bytes.push(b'\n');
    atomic_write_bytes(path, &bytes, mode)
}

pub(crate) fn atomic_write_text(path: &Path, value: &str, mode: u32) -> Result<(), CliError> {
    atomic_write_bytes(path, value.as_bytes(), mode)
}

fn atomic_write_bytes(path: &Path, bytes: &[u8], mode: u32) -> Result<(), CliError> {
    if let Some(parent) = path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|err| {
            CliError::runtime(format!("failed to create directory {}: {err}", parent.display()))
        })?;
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = unique_temp_path_for(path);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(&tmp_path).map_err(|err| {
        CliError::runtime(format!("failed to create temp file {}: {err}", tmp_path.display()))
    })?;
    if let Err(err) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::runtime(format!(
            "failed to write temp file {}: {err}",
            tmp_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CliError::runtime(format!(
                "failed to set permissions on {}: {err}",
                tmp_path.display()
            )));
        }
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::runtime(format!(
            "failed to replace {} atomically: {err}",
            path.display()
        )));
    }
    let _ = File::open(parent).and_then(|dir| dir.sync_all());
    Ok(())
}

fn unique_temp_path_for(path: &Path) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let filename = path.file_name().and_then(|name| name.to_str()).unwrap_or("sts-key");
    path.parent().unwrap_or_else(|| Path::new(".")).join(format!(
        ".{filename}.{}.{}.tmp",
        std::process::id(),
        nanos
    ))
}

pub(crate) struct RotationLock {
    path: PathBuf,
}

impl RotationLock {
    pub(crate) fn acquire(key_file: &Path) -> Result<Self, CliError> {
        let mut lock_name = key_file.as_os_str().to_os_string();
        lock_name.push(".rotate.lock");
        let lock_path = PathBuf::from(lock_name);
        if let Some(parent) = lock_path.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|err| {
                CliError::runtime(format!(
                    "failed to create lock directory {}: {err}",
                    parent.display()
                ))
            })?;
        }
        OpenOptions::new().write(true).create_new(true).open(&lock_path).map_err(|err| {
            CliError::runtime(format!(
                "failed to acquire rotation lock {}: {err}",
                lock_path.display()
            ))
        })?;
        Ok(Self { path: lock_path })
    }
}

impl Drop for RotationLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(crate) fn unix_timestamp_now() -> Result<i64, CliError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| CliError::runtime(format!("system clock is before Unix epoch: {err}")))?
        .as_secs();
    i64::try_from(seconds)
        .map_err(|_| CliError::runtime("system time exceeds supported JWT timestamp range"))
}

fn push_form_param(
    form: &mut Vec<(String, String)>,
    name: &str,
    value: &str,
) -> Result<(), CliError> {
    if value.trim().is_empty() {
        return Err(CliError::usage(format!("exchange parameter {name} must not be empty")));
    }
    form.push((name.to_string(), value.to_string()));
    Ok(())
}

fn render_exchange_error(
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

async fn render_exchange_success(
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
    let jwks = load_exchange_jwks(args, client).await?;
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

async fn load_exchange_jwks(
    args: &ExchangeArgs,
    client: &reqwest::Client,
) -> Result<Option<(JwksDocument, String)>, CliError> {
    if let Some(path) = &args.jwks_file {
        let raw = fs::read_to_string(path).map_err(|err| {
            CliError::runtime(format!("failed to read JWKS file {}: {err}", sanitize_path(path)))
        })?;
        return parse_exchange_jwks_document(&raw, "JWKS file")
            .map(|jwks| Some((jwks, "file".to_string())));
    }
    if let Some(url) = &args.jwks_url {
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
            .map(|jwks| Some((jwks, "url".to_string())));
    }
    Ok(None)
}

async fn load_jwks_for_verification(
    jwks_file: Option<&Path>,
    jwks_url: Option<&str>,
    client: &reqwest::Client,
) -> Result<(JwksDocument, String), CliError> {
    if let Some(path) = jwks_file {
        let raw = fs::read_to_string(path).map_err(|err| {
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

fn parse_exchange_jwks_document(raw: &str, label: &str) -> Result<JwksDocument, CliError> {
    let value: serde_json::Value = serde_json::from_str(raw)
        .map_err(|err| CliError::usage(format!("{label} is invalid JSON: {err}")))?;
    let keys = normalize_jwks_value(&value)?;
    inspect_public_keys(&keys)?;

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

fn render_token_verify_map_lines(safe: &serde_json::Map<String, serde_json::Value>) -> String {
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
