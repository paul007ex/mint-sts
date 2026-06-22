#![forbid(unsafe_code)]

#[cfg(feature = "pqc-openssl-unstable")]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
#[cfg(feature = "pqc-openssl-unstable")]
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use sts_dpop::{DpopHolderKey, DpopProofBuild, dpop_htu_for_request_uri, generate_dpop_jti};
use sts_jose::JwksDocument;

use crate::render::{
    load_jwks_for_verification, render_exchange_error, render_exchange_success,
    render_token_verify_map_lines, token_verify_safe_map,
};
use crate::util::{sanitize_oauth_text, sanitize_path};
use crate::{
    CliError, ExchangeArgs, ExchangeOutputFormat, TOKEN_EXCHANGE_GRANT_TYPE, TokenVerifyArgs,
};

pub(crate) async fn verify_token(args: TokenVerifyArgs) -> Result<String, CliError> {
    let token = read_secret_file(&args.token_file, "token")?;
    let client = reqwest::Client::new();
    let (jwks, source) =
        load_jwks_for_verification(args.jwks_file.as_deref(), args.jwks_url.as_deref(), &client)
            .await?;
    let verified =
        sts_jose::verify_claims_against_jwks_with_header::<serde_json::Value>(&token, &jwks)
            .map_err(|err| {
                CliError::runtime(format!(
                    "token verification failed: {}",
                    sanitize_oauth_text(&err.to_string())
                ))
            })?;
    let safe = token_verify_safe_map(&token, &source, &verified);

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
        let htu = resolve_dpop_htu(args, &token_endpoint)?;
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

fn resolve_dpop_htu(args: &ExchangeArgs, token_endpoint: &str) -> Result<String, CliError> {
    let htu_source = args.dpop_htu.as_deref().unwrap_or(token_endpoint).trim();
    dpop_htu_for_request_uri(htu_source)
        .map_err(|err| CliError::usage(format!("invalid DPoP htu URI: {err}")))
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

#[cfg(feature = "pqc-openssl-unstable")]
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

#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) fn atomic_write_text(path: &Path, value: &str, mode: u32) -> Result<(), CliError> {
    atomic_write_bytes(path, value.as_bytes(), mode)
}

#[cfg(feature = "pqc-openssl-unstable")]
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

#[cfg(feature = "pqc-openssl-unstable")]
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

pub(crate) async fn load_exchange_jwks(
    args: &ExchangeArgs,
    client: &reqwest::Client,
) -> Result<Option<(JwksDocument, String)>, CliError> {
    if let Some(path) = &args.jwks_file {
        let raw = fs::read_to_string(path).map_err(|err| {
            CliError::runtime(format!("failed to read JWKS file {}: {err}", sanitize_path(path)))
        })?;
        return crate::render::parse_exchange_jwks_document(&raw, "JWKS file")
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
        return crate::render::parse_exchange_jwks_document(&raw, "JWKS URL")
            .map(|jwks| Some((jwks, "url".to_string())));
    }
    Ok(None)
}
