use std::path::PathBuf;

use url::Url;

use super::{optional_path, parse_env_usize, require_value};
use crate::{
    ConfigError, ConfigErrorKind, ConfigSource, RedisTlsConfig, ReplayBackend, RevocationBackend,
};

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
