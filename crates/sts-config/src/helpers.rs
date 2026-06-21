use std::collections::BTreeSet;
use std::path::PathBuf;

use url::{Host, Url};

use super::{
    ClientAuthPolicy, ConfigError, ConfigErrorKind, ConfigSource, DEFAULT_INBOUND_ASSERTION_ALG,
    DEFAULT_PQC_PREFERRED, DEFAULT_PQC_PREFERRED_ALGS, RedisTlsConfig, ReplayBackend,
    RevocationBackend, TokenExchangeMode,
};

pub(crate) fn require_value(
    source: &ConfigSource,
    key: &str,
    message: &str,
) -> Result<String, ConfigError> {
    source
        .get(key)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| {
            ConfigError::new(
                ConfigErrorKind::MissingEnv,
                Some(key.to_string()),
                message.to_string(),
            )
        })
}

pub(crate) fn require_gateway_issuer(source: &ConfigSource) -> Result<String, ConfigError> {
    require_issuer_var(source, "OBO_STS_ISSUER", "set OBO_STS_ISSUER to the public STS issuer")
}

fn require_issuer_var(
    source: &ConfigSource,
    key: &str,
    message: &str,
) -> Result<String, ConfigError> {
    if let Some(value) = source.get(key) {
        return validate_issuer(value, key);
    }
    Err(ConfigError::new(ConfigErrorKind::MissingEnv, Some(key.to_string()), message.to_string()))
}

pub(crate) fn require_http_addr(source: &ConfigSource) -> Result<String, ConfigError> {
    require_value(
        source,
        "STS_HTTP_ADDR",
        "set STS_HTTP_ADDR to the bind host:port for the STS server",
    )
}

pub(crate) fn require_file_path(source: &ConfigSource, key: &str) -> Result<PathBuf, ConfigError> {
    Ok(PathBuf::from(require_value(source, key, &format!("set {key} to a local file path"))?))
}

pub(crate) fn require_signing_provider(source: &ConfigSource) -> Result<String, ConfigError> {
    require_value(
        source,
        "STS_SIGNING_PROVIDER",
        "set STS_SIGNING_PROVIDER to one of: file, mock-external, aws-kms, gcp-kms, pkcs11",
    )
    .map(|value| value.trim().to_ascii_lowercase())
}

pub(crate) fn require_issuer(source: &ConfigSource) -> Result<String, ConfigError> {
    if let Some(value) = source.get("IDP_ISSUER") {
        return validate_issuer(value, "IDP_ISSUER");
    }
    if let Some(value) = source.get("OKTA_ISSUER") {
        return validate_issuer(value, "OKTA_ISSUER");
    }
    Err(ConfigError::new(
        ConfigErrorKind::MissingEnv,
        Some("IDP_ISSUER".to_string()),
        "set IDP_ISSUER (or OKTA_ISSUER) to the OIDC issuer that signs subject tokens",
    ))
}

pub(crate) fn require_expected_aud(source: &ConfigSource) -> Result<BTreeSet<String>, ConfigError> {
    let raw = source.get("EXPECTED_SUBJECT_AUD").ok_or_else(|| {
        ConfigError::new(
            ConfigErrorKind::MissingEnv,
            Some("EXPECTED_SUBJECT_AUD".to_string()),
            "set EXPECTED_SUBJECT_AUD to the subject-token audience",
        )
    })?;
    let values = split_csv_set(raw);
    if values.is_empty() {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("EXPECTED_SUBJECT_AUD".to_string()),
            "EXPECTED_SUBJECT_AUD contains no non-empty entries",
        ));
    }
    Ok(values)
}

pub(crate) fn validate_issuer(value: &str, key: &str) -> Result<String, ConfigError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some(key.to_string()),
            "issuer must not be empty",
        ));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some(key.to_string()),
            "issuer must not contain whitespace",
        ));
    }
    let parsed = Url::parse(trimmed).map_err(|err| {
        ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some(key.to_string()),
            format!("issuer must be an absolute URL: {err}"),
        )
    })?;
    if parsed.host_str().is_none() {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some(key.to_string()),
            "issuer must include a host",
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some(key.to_string()),
            "issuer must not contain a query or fragment component",
        ));
    }
    let is_loopback = match parsed.host() {
        Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(host)) => host.is_loopback(),
        Some(Host::Ipv6(host)) => host.is_loopback(),
        None => false,
    };
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some(key.to_string()),
            "issuer must use https, except http is allowed for loopback local development",
        ));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

pub(crate) fn parse_actor_ids(source: &ConfigSource) -> Result<BTreeSet<String>, ConfigError> {
    let ids = split_csv_set(
        require_value(source, "ACTOR_IDS", "set ACTOR_IDS to at least one actor identity")?
            .as_str(),
    );
    if ids.is_empty() {
        return Err(ConfigError::new(
            ConfigErrorKind::MissingEnv,
            Some("ACTOR_IDS".to_string()),
            "set ACTOR_IDS to at least one actor identity",
        ));
    }
    Ok(ids)
}

pub(crate) fn parse_client_ids(source: &ConfigSource) -> Result<BTreeSet<String>, ConfigError> {
    let ids = split_csv_set(
        require_value(
            source,
            "CLIENT_IDS",
            "set CLIENT_IDS to at least one OAuth client identity",
        )?
        .as_str(),
    );
    if ids.is_empty() {
        return Err(ConfigError::new(
            ConfigErrorKind::MissingEnv,
            Some("CLIENT_IDS".to_string()),
            "set CLIENT_IDS to at least one OAuth client identity",
        ));
    }
    Ok(ids)
}

pub(crate) fn parse_token_exchange_mode(
    source: &ConfigSource,
) -> Result<TokenExchangeMode, ConfigError> {
    let raw = require_value(
        source,
        "STS_TOKEN_EXCHANGE_MODE",
        "set STS_TOKEN_EXCHANGE_MODE to delegation, impersonation, or both",
    )?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "delegation" => Ok(TokenExchangeMode::Delegation),
        "impersonation" => Ok(TokenExchangeMode::Impersonation),
        "both" => Ok(TokenExchangeMode::Both),
        other => Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_TOKEN_EXCHANGE_MODE".to_string()),
            format!("must be delegation, impersonation, or both; got {other:?}"),
        )),
    }
}

pub(crate) fn parse_client_auth_policy(
    source: &ConfigSource,
) -> Result<ClientAuthPolicy, ConfigError> {
    let raw = require_value(
        source,
        "CLIENT_AUTH_POLICY",
        "set CLIENT_AUTH_POLICY to auto, actor_token_allowed, or private_key_jwt_required",
    )?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" | "actor_token_allowed" => Ok(ClientAuthPolicy::Auto),
        "private_key_jwt_required" => Ok(ClientAuthPolicy::PrivateKeyJwtRequired),
        other => Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("CLIENT_AUTH_POLICY".to_string()),
            format!(
                "must be auto, actor_token_allowed, or private_key_jwt_required; got {other:?}"
            ),
        )),
    }
}

pub(crate) fn parse_replay_backend(source: &ConfigSource) -> Result<ReplayBackend, ConfigError> {
    let raw =
        require_value(source, "STS_REPLAY_BACKEND", "set STS_REPLAY_BACKEND to memory or file")?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "memory" | "in_memory" => Ok(ReplayBackend::Memory),
        "file" => {
            let raw_dir = source
                .get("STS_REPLAY_DIR")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    ConfigError::new(
                        ConfigErrorKind::MissingEnv,
                        Some("STS_REPLAY_DIR".to_string()),
                        "set STS_REPLAY_DIR when STS_REPLAY_BACKEND=file",
                    )
                })?;
            Ok(ReplayBackend::File { dir: PathBuf::from(raw_dir) })
        }
        "redis" | "valkey" => {
            let (url, key_prefix, timeout_ms, require_tls, tls) = parse_redis_state_config(source)?;
            Ok(ReplayBackend::Redis { url, key_prefix, timeout_ms, require_tls, tls })
        }
        other => Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_REPLAY_BACKEND".to_string()),
            format!("must be memory, file, or redis; got {other:?}"),
        )),
    }
}

pub(crate) fn parse_revocation_backend(
    source: &ConfigSource,
) -> Result<RevocationBackend, ConfigError> {
    let raw = require_value(
        source,
        "STS_REVOCATION_BACKEND",
        "set STS_REVOCATION_BACKEND to memory or file",
    )?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "memory" | "in_memory" => Ok(RevocationBackend::Memory),
        "file" => {
            let raw_dir = source
                .get("STS_REVOCATION_DIR")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    ConfigError::new(
                        ConfigErrorKind::MissingEnv,
                        Some("STS_REVOCATION_DIR".to_string()),
                        "set STS_REVOCATION_DIR when STS_REVOCATION_BACKEND=file",
                    )
                })?;
            Ok(RevocationBackend::File { dir: PathBuf::from(raw_dir) })
        }
        "redis" | "valkey" => {
            let (url, key_prefix, timeout_ms, require_tls, tls) = parse_redis_state_config(source)?;
            Ok(RevocationBackend::Redis { url, key_prefix, timeout_ms, require_tls, tls })
        }
        other => Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_REVOCATION_BACKEND".to_string()),
            format!("must be memory, file, or redis; got {other:?}"),
        )),
    }
}

fn parse_redis_state_config(
    source: &ConfigSource,
) -> Result<(String, String, u64, bool, RedisTlsConfig), ConfigError> {
    let url = require_value(
        source,
        "STS_REDIS_URL",
        "set STS_REDIS_URL when STS_REPLAY_BACKEND or STS_REVOCATION_BACKEND is redis",
    )?;
    let scheme = validate_redis_url(&url)?;
    let require_tls = parse_required_bool(
        source,
        "STS_REDIS_REQUIRE_TLS",
        "set STS_REDIS_REQUIRE_TLS=true for production rediss:// Redis/Valkey, or false only for local plaintext validation",
    )?;
    if require_tls && scheme != "rediss" {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_REDIS_URL".to_string()),
            "STS_REDIS_URL must use rediss:// when STS_REDIS_REQUIRE_TLS=true",
        ));
    }

    let key_prefix = require_value(
        source,
        "STS_REDIS_KEY_PREFIX",
        "set STS_REDIS_KEY_PREFIX to a deployment-owned Redis key namespace",
    )?;
    validate_redis_key_prefix(&key_prefix)?;

    require_value(
        source,
        "STS_REDIS_TIMEOUT_MS",
        "set STS_REDIS_TIMEOUT_MS when STS_REPLAY_BACKEND or STS_REVOCATION_BACKEND is redis",
    )?;
    let timeout_ms = parse_env_usize(source, "STS_REDIS_TIMEOUT_MS", 0, Some(1), Some(30_000))?;
    let tls = parse_redis_tls_config(source, require_tls)?;
    Ok((url, key_prefix, timeout_ms as u64, require_tls, tls))
}

fn parse_redis_tls_config(
    source: &ConfigSource,
    require_tls: bool,
) -> Result<RedisTlsConfig, ConfigError> {
    let ca_file = optional_path(source, "STS_REDIS_TLS_CA_FILE");
    let client_cert_file = optional_path(source, "STS_REDIS_TLS_CLIENT_CERT_FILE");
    let client_key_file = optional_path(source, "STS_REDIS_TLS_CLIENT_KEY_FILE");

    if (ca_file.is_some() || client_cert_file.is_some() || client_key_file.is_some())
        && !require_tls
    {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_REDIS_REQUIRE_TLS".to_string()),
            "Redis TLS material requires STS_REDIS_REQUIRE_TLS=true",
        ));
    }

    match (client_cert_file.as_ref(), client_key_file.as_ref()) {
        (Some(_), Some(_)) | (None, None) => {}
        (Some(_), None) => {
            return Err(ConfigError::new(
                ConfigErrorKind::MissingEnv,
                Some("STS_REDIS_TLS_CLIENT_KEY_FILE".to_string()),
                "set STS_REDIS_TLS_CLIENT_KEY_FILE when STS_REDIS_TLS_CLIENT_CERT_FILE is set",
            ));
        }
        (None, Some(_)) => {
            return Err(ConfigError::new(
                ConfigErrorKind::MissingEnv,
                Some("STS_REDIS_TLS_CLIENT_CERT_FILE".to_string()),
                "set STS_REDIS_TLS_CLIENT_CERT_FILE when STS_REDIS_TLS_CLIENT_KEY_FILE is set",
            ));
        }
    }

    Ok(RedisTlsConfig { ca_file, client_cert_file, client_key_file })
}

fn optional_path(source: &ConfigSource, key: &str) -> Option<PathBuf> {
    source.get(key).map(str::trim).filter(|value| !value.is_empty()).map(PathBuf::from)
}

fn validate_redis_url(value: &str) -> Result<String, ConfigError> {
    let parsed = Url::parse(value).map_err(|_| {
        ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_REDIS_URL".to_string()),
            "STS_REDIS_URL must be an absolute redis:// or rediss:// URL",
        )
    })?;
    if !matches!(parsed.scheme(), "redis" | "rediss") {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_REDIS_URL".to_string()),
            "STS_REDIS_URL must use redis:// or rediss://",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_REDIS_URL".to_string()),
            "STS_REDIS_URL must include a host",
        ));
    }
    Ok(parsed.scheme().to_string())
}

fn parse_required_bool(
    source: &ConfigSource,
    key: &str,
    message: &str,
) -> Result<bool, ConfigError> {
    let raw = require_value(source, key, message)?;
    match raw.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some(key.to_string()),
            format!("{key} must be true or false"),
        )),
    }
}

fn validate_redis_key_prefix(value: &str) -> Result<(), ConfigError> {
    let value = value.trim();
    if value.is_empty() || value.len() > 64 {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_REDIS_KEY_PREFIX".to_string()),
            "must be 1-64 characters",
        ));
    }
    if !value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')) {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_REDIS_KEY_PREFIX".to_string()),
            "must contain only ASCII letters, digits, dash, underscore, dot, or colon",
        ));
    }
    Ok(())
}

pub(crate) fn parse_log_level(source: &ConfigSource) -> Result<String, ConfigError> {
    require_value(source, "LOG_LEVEL", "set LOG_LEVEL to trace, debug, info, warn, or error")
        .and_then(|raw| match raw.trim() {
            "trace" | "debug" | "info" | "warn" | "error" => Ok(raw),
            _ => Err(ConfigError::new(
                ConfigErrorKind::InvalidValue,
                Some("LOG_LEVEL".to_string()),
                "LOG_LEVEL must be trace, debug, info, warn, or error",
            )),
        })
}

fn parse_bool_value(raw: &str) -> Option<bool> {
    match raw.trim() {
        value if value.eq_ignore_ascii_case("true") => Some(true),
        value if value.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

pub(crate) fn parse_bool(
    source: &ConfigSource,
    key: &str,
    default: bool,
) -> Result<bool, ConfigError> {
    let raw = source.get(key).map(str::trim).unwrap_or("");
    if raw.is_empty() {
        return Ok(default);
    }
    parse_bool_value(raw).ok_or_else(|| {
        ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some(key.to_string()),
            format!("{key} must be true or false"),
        )
    })
}

pub(crate) fn parse_allow_non_pqc(source: &ConfigSource) -> Result<bool, ConfigError> {
    let pqc_preferred = parse_bool(source, "STS_PQC_PREFERRED", DEFAULT_PQC_PREFERRED)?;
    parse_bool(source, "STS_ALLOW_NON_PQC", !pqc_preferred)
}

pub(crate) fn parse_pqc_preferred_algs(source: &ConfigSource) -> Result<Vec<String>, ConfigError> {
    let raw = source.get("STS_PQC_PREFERRED_ALGS").unwrap_or(DEFAULT_PQC_PREFERRED_ALGS);
    let algs = split_csv_vec(raw);
    if algs.is_empty() {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_PQC_PREFERRED_ALGS".to_string()),
            "STS_PQC_PREFERRED_ALGS must contain at least one algorithm",
        ));
    }
    Ok(algs)
}

pub(crate) fn parse_sts_signing_alg(source: &ConfigSource) -> Result<String, ConfigError> {
    let Some(raw) = source.get("STS_SIGNING_ALG").map(str::trim).filter(|value| !value.is_empty())
    else {
        return Err(ConfigError::new(
            ConfigErrorKind::MissingEnv,
            Some("STS_SIGNING_ALG".to_string()),
            "set STS_SIGNING_ALG to RS256 or ML-DSA-65/87/44",
        ));
    };
    if let Some(alg) = canonical_jws_alg(raw) {
        return Ok(alg);
    }
    Err(ConfigError::new(
        ConfigErrorKind::InvalidValue,
        Some("STS_SIGNING_ALG".to_string()),
        format!("unsupported STS_SIGNING_ALG {raw}; expected RS256 or ML-DSA-65/87/44"),
    ))
}

pub(crate) fn parse_subject_token_signing_algs(
    source: &ConfigSource,
    _inbound_pqc_preferred: bool,
    allow_non_pqc_inbound: bool,
) -> Result<Vec<String>, ConfigError> {
    let raw = require_value(
        source,
        "STS_SUBJECT_TOKEN_SIGNING_ALGS",
        "set STS_SUBJECT_TOKEN_SIGNING_ALGS to one or more subject-token JWS algorithms",
    )?;
    let mut algs = split_csv_vec(&raw)
        .into_iter()
        .map(|alg| {
            canonical_jws_alg(&alg).ok_or_else(|| {
                ConfigError::new(
                    ConfigErrorKind::InvalidValue,
                    Some("STS_SUBJECT_TOKEN_SIGNING_ALGS".to_string()),
                    format!("unsupported subject-token signing algorithm {alg}"),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    dedup_preserving_order(&mut algs);
    if algs.is_empty() {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_SUBJECT_TOKEN_SIGNING_ALGS".to_string()),
            "STS_SUBJECT_TOKEN_SIGNING_ALGS must contain at least one algorithm",
        ));
    }
    if algs.iter().any(|alg| alg == "RS256") && !allow_non_pqc_inbound {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_SUBJECT_TOKEN_SIGNING_ALGS".to_string()),
            "RS256 subject tokens require STS_ALLOW_NON_PQC_INBOUND=true",
        ));
    }
    if !allow_non_pqc_inbound && !algs.iter().any(|alg| is_pqc_inbound_assertion_alg(alg)) {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_SUBJECT_TOKEN_SIGNING_ALGS".to_string()),
            "non-PQC subject tokens are disabled, but no PQC subject-token algorithm is configured",
        ));
    }
    Ok(algs)
}

pub(crate) fn parse_allow_non_pqc_inbound(
    source: &ConfigSource,
    inbound_pqc_preferred: bool,
) -> Result<bool, ConfigError> {
    parse_bool(source, "STS_ALLOW_NON_PQC_INBOUND", !inbound_pqc_preferred)
}

pub(crate) fn parse_inbound_assertion_algs(
    source: &ConfigSource,
    inbound_pqc_preferred: bool,
    allow_non_pqc_inbound: bool,
) -> Result<Vec<String>, ConfigError> {
    let raw = source.get("STS_INBOUND_ASSERTION_ALGS").map(str::trim);
    let mut algs = if let Some(raw) = raw.filter(|value| !value.is_empty()) {
        split_csv_vec(raw)
    } else {
        let mut defaults = Vec::new();
        if inbound_pqc_preferred {
            defaults.push(DEFAULT_INBOUND_ASSERTION_ALG.to_string());
        }
        if allow_non_pqc_inbound {
            defaults.push("RS256".to_string());
        }
        defaults
    };
    dedup_preserving_order(&mut algs);
    if algs.is_empty() {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_INBOUND_ASSERTION_ALGS".to_string()),
            "STS_INBOUND_ASSERTION_ALGS must contain at least one algorithm",
        ));
    }
    for alg in &mut algs {
        let Some(canonical) = canonical_jws_alg(alg) else {
            return Err(ConfigError::new(
                ConfigErrorKind::InvalidValue,
                Some("STS_INBOUND_ASSERTION_ALGS".to_string()),
                format!("unsupported inbound assertion signing algorithm {alg}"),
            ));
        };
        *alg = canonical;
    }
    dedup_preserving_order(&mut algs);
    if algs.iter().any(|alg| alg == "RS256") && !allow_non_pqc_inbound {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_INBOUND_ASSERTION_ALGS".to_string()),
            "RS256 inbound assertions require STS_ALLOW_NON_PQC_INBOUND=true",
        ));
    }
    if !allow_non_pqc_inbound && !algs.iter().any(|alg| is_pqc_inbound_assertion_alg(alg)) {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some("STS_INBOUND_ASSERTION_ALGS".to_string()),
            "non-PQC inbound assertions are disabled, but no PQC assertion algorithm is configured",
        ));
    }
    Ok(algs)
}

pub(crate) fn is_pqc_inbound_assertion_alg(alg: &str) -> bool {
    matches!(alg, "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87")
}

fn canonical_jws_alg(raw: &str) -> Option<String> {
    let normalized =
        raw.trim().replace(['_', ' '], "-").to_ascii_uppercase().replace("MLDSA", "ML-DSA");
    match normalized.as_str() {
        "RS256" | "CLASSICAL" => Some("RS256".to_string()),
        "ML-DSA-44" | "ML-DSA44" => Some("ML-DSA-44".to_string()),
        "ML-DSA-65" | "ML-DSA65" | "PQC" => Some("ML-DSA-65".to_string()),
        "ML-DSA-87" | "ML-DSA87" => Some("ML-DSA-87".to_string()),
        _ => None,
    }
}

pub(crate) fn dedup_preserving_order(values: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    values.retain(|value| seen.insert(value.clone()));
}

pub(crate) fn parse_env_int(
    source: &ConfigSource,
    key: &str,
    default: i64,
    minimum: Option<i64>,
    maximum: Option<i64>,
) -> Result<i64, ConfigError> {
    let raw = source.get(key).unwrap_or("");
    let raw = if raw.is_empty() { default.to_string() } else { raw.to_string() };
    let value = raw.trim().parse::<i64>().map_err(|_| {
        ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some(key.to_string()),
            format!("{key} must be an integer"),
        )
    })?;
    if minimum.is_some_and(|min| value < min) || maximum.is_some_and(|max| value > max) {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some(key.to_string()),
            format!("{key} out of range"),
        ));
    }
    Ok(value)
}

pub(crate) fn parse_env_usize(
    source: &ConfigSource,
    key: &str,
    default: usize,
    minimum: Option<usize>,
    maximum: Option<usize>,
) -> Result<usize, ConfigError> {
    let raw = source.get(key).unwrap_or("");
    let raw = if raw.is_empty() { default.to_string() } else { raw.to_string() };
    let value = raw.trim().parse::<usize>().map_err(|_| {
        ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some(key.to_string()),
            format!("{key} must be a non-negative integer"),
        )
    })?;
    if minimum.is_some_and(|min| value < min) || maximum.is_some_and(|max| value > max) {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidValue,
            Some(key.to_string()),
            format!("{key} out of range"),
        ));
    }
    Ok(value)
}

pub(crate) fn split_csv_set(raw: &str) -> BTreeSet<String> {
    split_csv_vec(raw).into_iter().collect()
}

pub(crate) fn split_csv_vec(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
        .collect()
}
