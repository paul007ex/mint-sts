use super::*;

/// Stable startup/bootstrap failure.
#[derive(Debug)]
pub enum BootstrapError {
    Config(ConfigError),
    Jose(JoseError),
    Verify(VerifyError),
    Replay(ReplayError),
    Io { path: PathBuf, message: String },
    InvalidJwks { label: String, message: String },
    InvalidBind { message: String },
}

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(err) => write!(f, "config error: {err}"),
            Self::Jose(err) => write!(f, "JOSE error: {err}"),
            Self::Verify(err) => write!(f, "verification error: {err}"),
            Self::Replay(err) => write!(f, "replay error: {err}"),
            Self::Io { path, message } => write!(f, "IO error for {}: {message}", path.display()),
            Self::InvalidJwks { label, message } => write!(f, "invalid {label}: {message}"),
            Self::InvalidBind { message } => write!(f, "invalid bind address: {message}"),
        }
    }
}

impl std::error::Error for BootstrapError {}

impl From<ConfigError> for BootstrapError {
    fn from(value: ConfigError) -> Self {
        Self::Config(value)
    }
}

impl From<JoseError> for BootstrapError {
    fn from(value: JoseError) -> Self {
        Self::Jose(value)
    }
}

impl From<VerifyError> for BootstrapError {
    fn from(value: VerifyError) -> Self {
        Self::Verify(value)
    }
}

impl From<ReplayError> for BootstrapError {
    fn from(value: ReplayError) -> Self {
        Self::Replay(value)
    }
}

const PRIVATE_JWK_MEMBERS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

/// Build a complete HTTP state from the process environment without serving.
pub async fn build_state_from_env() -> Result<HttpState, BootstrapError> {
    build_state_from_source(&ConfigSource::from_env()).await
}

/// Build a complete HTTP state from an explicit config source without serving.
pub async fn build_state_from_source(source: &ConfigSource) -> Result<HttpState, BootstrapError> {
    let config = RuntimeConfig::from_source(source)?;
    build_state_from_config(config).await
}

/// Build a complete HTTP state from an already-validated runtime config.
pub async fn build_state_from_config(config: RuntimeConfig) -> Result<HttpState, BootstrapError> {
    validate_inbound_assertion_algorithms(&config)?;
    let signer = load_signer(&config)?;
    let published_jwks = published_jwks(&config, signer.as_ref())?;
    let subject_jwks = load_subject_jwks(&config).await?;
    let actor_jwks = load_public_jwks_file(
        &config.actor_jwks_file,
        "actor JWKS",
        config.allow_insecure_actor_jwks,
        config.actor_jwks_sha256.as_deref(),
    )?;
    let client_jwks = load_public_jwks_file(
        &config.client_jwks_file,
        "client JWKS",
        config.allow_insecure_client_jwks,
        config.client_jwks_sha256.as_deref(),
    )?;
    let replay = build_replay_policy(&config).await?;
    let revocation = build_revocation_policy(&config).await?;
    let mut state = HttpState::new_with_signer_arc(
        config,
        signer,
        published_jwks,
        subject_jwks,
        actor_jwks,
        client_jwks,
        replay,
    );
    // #62: swap the default in-process revocation deny-list for the configured
    // backend (shared file-backed for multi-replica, else in-memory).
    state.revocations = Arc::new(RevocationState::new(revocation));
    Ok(state)
}

async fn build_replay_policy(config: &RuntimeConfig) -> Result<ReplayPolicy, BootstrapError> {
    match &config.replay_backend {
        ReplayBackend::Memory => {
            Ok(ReplayPolicy::new(InMemoryReplayStore::new(config.max_seen_jti, 256)))
        }
        ReplayBackend::File { dir } => {
            Ok(ReplayPolicy::new(FileReplayStore::new(dir, config.max_seen_jti, 256)?))
        }
        #[cfg(feature = "redis-state")]
        ReplayBackend::Redis { url, key_prefix, timeout_ms, require_tls: _, tls } => {
            let redis = RedisStateConfig {
                url: url.clone(),
                key_prefix: key_prefix.clone(),
                timeout: std::time::Duration::from_millis(*timeout_ms),
                tls: load_redis_tls_material(tls)?,
            };
            Ok(ReplayPolicy::new(RedisReplayStore::new(redis).await?))
        }
        #[cfg(not(feature = "redis-state"))]
        ReplayBackend::Redis { .. } => Err(redis_feature_not_enabled("STS_REPLAY_BACKEND")),
    }
}

async fn build_revocation_policy(
    config: &RuntimeConfig,
) -> Result<RevocationPolicy, BootstrapError> {
    match &config.revocation_backend {
        RevocationBackend::Memory => Ok(RevocationPolicy::new(InMemoryRevocationStore::new())),
        RevocationBackend::File { dir } => {
            Ok(RevocationPolicy::new(FileRevocationStore::new(dir, config.max_seen_jti)?))
        }
        #[cfg(feature = "redis-state")]
        RevocationBackend::Redis { url, key_prefix, timeout_ms, require_tls: _, tls } => {
            let redis = RedisStateConfig {
                url: url.clone(),
                key_prefix: key_prefix.clone(),
                timeout: std::time::Duration::from_millis(*timeout_ms),
                tls: load_redis_tls_material(tls)?,
            };
            Ok(RevocationPolicy::new(RedisRevocationStore::new(redis).await?))
        }
        #[cfg(not(feature = "redis-state"))]
        RevocationBackend::Redis { .. } => Err(redis_feature_not_enabled("STS_REVOCATION_BACKEND")),
    }
}

#[cfg(feature = "redis-state")]
fn load_redis_tls_material(
    config: &sts_config::RedisTlsConfig,
) -> Result<RedisTlsMaterial, BootstrapError> {
    Ok(RedisTlsMaterial {
        root_cert: read_optional_secret_file(config.ca_file.as_ref())?,
        client_cert: read_optional_secret_file(config.client_cert_file.as_ref())?,
        client_key: read_optional_secret_file(config.client_key_file.as_ref())?,
    })
}

#[cfg(feature = "redis-state")]
fn read_optional_secret_file(path: Option<&PathBuf>) -> Result<Option<Vec<u8>>, BootstrapError> {
    path.map(|path| {
        fs::read(path).map_err(|err| BootstrapError::Io {
            path: path.clone(),
            message: format!("failed to read Redis TLS material: {err}"),
        })
    })
    .transpose()
}

#[cfg(not(feature = "redis-state"))]
fn redis_feature_not_enabled(key: &str) -> BootstrapError {
    BootstrapError::Config(ConfigError::new(
        sts_config::ConfigErrorKind::InvalidValue,
        Some(key.to_string()),
        "redis backend requires a binary built with the redis-state feature",
    ))
}

fn validate_inbound_assertion_algorithms(config: &RuntimeConfig) -> Result<(), BootstrapError> {
    for alg in &config.inbound_assertion_algs {
        if is_pqc_jws_alg(alg) {
            validate_pqc_inbound_assertion_backend(alg)?;
        }
    }
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
fn validate_pqc_inbound_assertion_backend(_alg: &str) -> Result<(), BootstrapError> {
    Ok(())
}

#[cfg(not(feature = "pqc-openssl-unstable"))]
fn validate_pqc_inbound_assertion_backend(alg: &str) -> Result<(), BootstrapError> {
    Err(BootstrapError::Jose(JoseError::new(
        JoseErrorKind::UnsupportedAlgorithm,
        format!("PQC inbound assertion verification backend is not available for {alg}"),
    )))
}

/// Start the production HTTP server from process environment.
pub async fn serve_from_env() -> Result<(), BootstrapError> {
    let source = ConfigSource::from_env();
    let config = RuntimeConfig::from_source(&source)?;
    init_tracing(&config);
    let addr = parse_bind_addr(&config)?;
    let state = build_state_from_config(config).await?;
    let listener = tokio::net::TcpListener::bind(addr).await.map_err(|err| {
        BootstrapError::InvalidBind { message: format!("failed to bind {addr}: {err}") }
    })?;
    axum::serve(listener, router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|err| BootstrapError::InvalidBind { message: format!("server failed: {err}") })
}

fn init_tracing(config: &RuntimeConfig) {
    let max_level = match config.log_level.as_str() {
        "trace" => tracing_subscriber::filter::LevelFilter::TRACE,
        "debug" => tracing_subscriber::filter::LevelFilter::DEBUG,
        "info" => tracing_subscriber::filter::LevelFilter::INFO,
        "warn" => tracing_subscriber::filter::LevelFilter::WARN,
        "error" => tracing_subscriber::filter::LevelFilter::ERROR,
        _ => tracing_subscriber::filter::LevelFilter::INFO,
    };

    let result = if config.log_format_json {
        tracing_subscriber::fmt().with_max_level(max_level).json().try_init()
    } else {
        tracing_subscriber::fmt().with_max_level(max_level).try_init()
    };

    let _ = result;
}

/// Resolves when the process receives SIGTERM (Kubernetes rollout / scale-in) or
/// Ctrl-C, so in-flight token exchanges drain instead of being reset (#206, 12-factor IX).
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            // If the SIGTERM handler can't be installed, fall back to Ctrl-C only
            // rather than exiting; never block shutdown forever.
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

/// Validate startup inputs from process environment without binding a port.
pub async fn bootstrap_check_from_env() -> Result<(), BootstrapError> {
    let source = ConfigSource::from_env();
    bootstrap_check_from_source(&source).await
}

/// Validate startup inputs from an explicit source without binding a port.
pub async fn bootstrap_check_from_source(source: &ConfigSource) -> Result<(), BootstrapError> {
    let config = RuntimeConfig::from_source(source)?;
    parse_bind_addr(&config)?;
    build_state_from_config(config).await.map(|_| ())
}

fn parse_bind_addr(config: &RuntimeConfig) -> Result<SocketAddr, BootstrapError> {
    let addr: SocketAddr = config.http_addr.parse().map_err(|err| BootstrapError::InvalidBind {
        message: format!("STS_HTTP_ADDR must be host:port, got {:?}: {err}", config.http_addr),
    })?;
    if config.our_issuer.starts_with("http://")
        && !is_loopback_ip(addr.ip())
        && !config.allow_insecure_http_bind
    {
        return Err(BootstrapError::InvalidBind {
            message: "refusing non-loopback plaintext bind for http issuer; use https issuer or set ALLOW_INSECURE_HTTP_BIND=true".to_string(),
        });
    }
    Ok(addr)
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback(),
    }
}

fn load_signer(config: &RuntimeConfig) -> Result<Arc<dyn JoseSigner>, BootstrapError> {
    match config.sts_signing_provider.as_str() {
        "" | "file" => load_file_signer(config),
        "mock-external" => load_mock_external_signer(config),
        other => Err(BootstrapError::Jose(JoseError::new(
            JoseErrorKind::UnsupportedAlgorithm,
            format!("unsupported STS signing provider {other:?}"),
        ))),
    }
}

fn load_file_signer(config: &RuntimeConfig) -> Result<Arc<dyn JoseSigner>, BootstrapError> {
    let raw = read_checked_file(
        &config.obo_sts_key_file,
        "STS signing key",
        config.allow_insecure_key_file,
    )?;
    let selection = BackendSelection::parse(&config.sts_signing_alg);
    if matches!(selection, BackendSelection::RequestedPqc(_)) {
        return load_pqc_signer(&selection, &raw, config.our_kid.clone());
    }
    let trimmed = raw.trim_start();
    let signer = if trimmed.starts_with("-----BEGIN") {
        RsaJoseSigner::from_pkcs1_pem_for_backend(&selection, raw, config.our_kid.clone())
            .map_err(BootstrapError::from)
    } else {
        RsaJoseSigner::from_private_jwk_for_backend(&selection, raw, config.our_kid.clone())
            .map_err(BootstrapError::from)
    }?;
    Ok(Arc::new(signer))
}

fn load_mock_external_signer(
    config: &RuntimeConfig,
) -> Result<Arc<dyn JoseSigner>, BootstrapError> {
    let selection = BackendSelection::parse(&config.sts_signing_alg);
    if !matches!(selection, BackendSelection::Classical) {
        return Err(BootstrapError::Jose(JoseError::new(
            JoseErrorKind::UnsupportedAlgorithm,
            "mock-external signing provider currently supports RS256 only",
        )));
    }
    let public_jwks_file = config.sts_signing_public_jwks_file.as_ref().ok_or_else(|| {
        BootstrapError::Config(ConfigError::new(
            sts_config::ConfigErrorKind::MissingEnv,
            Some("STS_SIGNING_PUBLIC_JWKS_FILE".to_string()),
            "set STS_SIGNING_PUBLIC_JWKS_FILE when STS_SIGNING_PROVIDER=mock-external",
        ))
    })?;
    let mock_key_file = config.mock_external_signer_key_file.as_ref().ok_or_else(|| {
        BootstrapError::Config(ConfigError::new(
            sts_config::ConfigErrorKind::MissingEnv,
            Some("STS_MOCK_EXTERNAL_SIGNER_KEY_FILE".to_string()),
            "set STS_MOCK_EXTERNAL_SIGNER_KEY_FILE when STS_SIGNING_PROVIDER=mock-external",
        ))
    })?;
    let public_jwks = load_public_jwks_file(
        public_jwks_file,
        "STS signing public JWKS",
        config.allow_insecure_jwks,
        None,
    )?;
    let public_jwk =
        public_jwks.keys.iter().find(|key| key.kid == config.our_kid).cloned().ok_or_else(
            || BootstrapError::InvalidJwks {
                label: "STS signing public JWKS".to_string(),
                message: format!("no public key found for configured kid {}", config.our_kid),
            },
        )?;
    let raw = read_checked_file(
        mock_key_file,
        "mock external signing key",
        config.allow_insecure_key_file,
    )?;
    let provider = MockExternalRs256Provider::from_private_jwk_for_backend(&selection, raw)
        .map_err(BootstrapError::from)?;
    let signer =
        ExternalRs256JoseSigner::new(config.our_kid.clone(), public_jwk, Arc::new(provider))
            .map_err(BootstrapError::from)?;
    verify_external_signer_at_bootstrap(&signer)?;
    Ok(Arc::new(signer))
}

fn verify_external_signer_at_bootstrap(signer: &dyn JoseSigner) -> Result<(), BootstrapError> {
    let claims = sts_core::MintedClaims::new(
        "bootstrap-self-check",
        "bootstrap-subject",
        "bootstrap-audience",
        "bootstrap.scope",
        1,
        2,
        "bootstrap-jti",
        "bootstrap-actor",
    );
    let token = signer.sign_claims(&claims).map_err(BootstrapError::from)?;
    signer.verify_claims(&token).map_err(BootstrapError::from)?;
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
fn load_pqc_signer(
    selection: &BackendSelection,
    raw: &str,
    fallback_kid: String,
) -> Result<Arc<dyn JoseSigner>, BootstrapError> {
    if raw.trim_start().starts_with("-----BEGIN") {
        return Err(BootstrapError::Jose(JoseError::new(
            sts_jose::JoseErrorKind::InvalidKey,
            "ML-DSA signing requires an RFC 9964 AKP private JWK seed, not PEM",
        )));
    }
    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(selection, raw, fallback_kid)
        .map_err(BootstrapError::from)?;
    Ok(Arc::new(signer))
}

#[cfg(not(feature = "pqc-openssl-unstable"))]
fn load_pqc_signer(
    selection: &BackendSelection,
    _raw: &str,
    _fallback_kid: String,
) -> Result<Arc<dyn JoseSigner>, BootstrapError> {
    sts_jose::resolve_backend(selection).map_err(BootstrapError::from)?;
    Err(BootstrapError::Jose(JoseError::new(
        sts_jose::JoseErrorKind::UnsupportedAlgorithm,
        "PQC signing backend is not available in this build",
    )))
}

fn published_jwks(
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

async fn load_subject_jwks(config: &RuntimeConfig) -> Result<JwksDocument, BootstrapError> {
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

fn read_checked_file(
    path: &Path,
    label: &str,
    allow_insecure_writable: bool,
) -> Result<String, BootstrapError> {
    check_file_mode(path, label, allow_insecure_writable)?;
    fs::read_to_string(path)
        .map_err(|err| BootstrapError::Io { path: path.to_path_buf(), message: err.to_string() })
}

fn check_file_mode(
    path: &Path,
    label: &str,
    allow_insecure_writable: bool,
) -> Result<(), BootstrapError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let Ok(metadata) = fs::metadata(path) else {
            return Ok(());
        };
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o022 != 0 && !allow_insecure_writable {
            return Err(BootstrapError::Io {
                path: path.to_path_buf(),
                message: format!(
                    "{label} is group/world-writable (mode {mode:o}); chmod 600 or set the explicit insecure override"
                ),
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, label, allow_insecure_writable);
    }
    Ok(())
}
