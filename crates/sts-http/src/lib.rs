#![forbid(unsafe_code)]

//! HTTP surface for `qumint-sts`.
//!
//! This crate owns route names, response headers, form parsing, and OAuth-shaped
//! error rendering. Token policy, verification, replay, and signing remain in
//! their owning crates.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{OriginalUri, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue, PRAGMA,
    WWW_AUTHENTICATE,
};
use http::{HeaderMap, StatusCode};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sts_config::{
    ClientAuthPolicy, ConfigError, ConfigSource, ReplayBackend, RevocationBackend, RuntimeConfig,
    TokenExchangeMode,
};
use sts_core::{
    ACCESS_TOKEN_TYPE, ActClaim, ExchangeRequest, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE,
    build_act, build_scoped_payload, downscope, resolve_target,
};
use sts_dpop::{
    DPOP_SIGNING_ALGS_SUPPORTED, DpopBinding, DpopError, DpopProofRequest, validate_dpop_proof,
};
#[cfg(feature = "pqc-openssl-unstable")]
use sts_jose::MlDsaJoseSigner;
use sts_jose::{
    BackendSelection, ExternalRs256JoseSigner, JoseError, JoseErrorKind, JoseSigner, JwksDocument,
    MockExternalRs256Provider, PublicJwk, RsaJoseSigner, is_pqc_jws_alg,
    rsa_public_key_bits_from_jwk, validate_public_jwk, verify_claims_against_jwks_with_header,
};
use sts_replay::{
    FileReplayStore, FileRevocationStore, InMemoryReplayStore, InMemoryRevocationStore,
    ReplayError, ReplayErrorKind, ReplayPolicy, RevocationPolicy, dpop_replay_key,
};
use sts_verify::{
    AssertionClaims, AssertionVerificationOptions, SubjectTokenClaims, VerifyError,
    VerifyErrorKind, resolve_idp_jwks, verify_assertion_with_allowed_algs, verify_subject_token,
};
use url::Url;

mod metadata;
mod util;

pub use metadata::{
    AuthorizationServerMetadata, HttpError, ProtectedResourceMetadata, TokenResponse,
};
use metadata::{
    OnlineTokenForm, jwks, livez, metadata, method_not_allowed, metrics, openapi,
    parse_online_token_form, parse_token_form, protected_resource_challenge,
    protected_resource_metadata, readyz, required_online_token, token_method_not_allowed,
};
use util::{
    act_claim_from_value, hex_lower, join_scopes, new_jti, public_cache_headers, token_headers,
    unix_now,
};

const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");
const DPOP_HEADER: HeaderName = HeaderName::from_static("dpop");
const METRICS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
const CURATED_OPENAPI_JSON: &str = include_str!("../openapi.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectiveExchangeMode {
    Delegation,
    Impersonation,
}

struct VerifiedExchange {
    subject_claims: SubjectTokenClaims,
    subject_sub: String,
    target: String,
    scope: String,
    client_claims: Option<AssertionClaims>,
    dpop_binding: Option<DpopBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SigningDecision {
    alg: String,
    pqc_fallback: bool,
    pqc_fallback_reason: Option<&'static str>,
}

/// Shared HTTP runtime state.
#[derive(Clone)]
pub struct HttpState {
    pub config: RuntimeConfig,
    pub signer: Arc<dyn JoseSigner>,
    pub published_jwks: JwksDocument,
    pub subject_jwks: JwksDocument,
    pub actor_jwks: JwksDocument,
    pub client_jwks: JwksDocument,
    pub replay: Arc<ReplayPolicy>,
    revocations: Arc<RevocationState>,
    metrics: Arc<MetricsState>,
}

impl HttpState {
    pub fn new<S>(
        config: RuntimeConfig,
        signer: S,
        subject_jwks: JwksDocument,
        actor_jwks: JwksDocument,
        client_jwks: JwksDocument,
        replay: ReplayPolicy,
    ) -> Self
    where
        S: JoseSigner + 'static,
    {
        let published_jwks = signer.public_jwks();
        Self::new_with_published_jwks(
            config,
            signer,
            published_jwks,
            subject_jwks,
            actor_jwks,
            client_jwks,
            replay,
        )
    }

    pub fn new_with_published_jwks<S>(
        config: RuntimeConfig,
        signer: S,
        published_jwks: JwksDocument,
        subject_jwks: JwksDocument,
        actor_jwks: JwksDocument,
        client_jwks: JwksDocument,
        replay: ReplayPolicy,
    ) -> Self
    where
        S: JoseSigner + 'static,
    {
        Self::new_with_signer_arc(
            config,
            Arc::new(signer),
            published_jwks,
            subject_jwks,
            actor_jwks,
            client_jwks,
            replay,
        )
    }

    pub fn new_with_signer_arc(
        config: RuntimeConfig,
        signer: Arc<dyn JoseSigner>,
        published_jwks: JwksDocument,
        subject_jwks: JwksDocument,
        actor_jwks: JwksDocument,
        client_jwks: JwksDocument,
        replay: ReplayPolicy,
    ) -> Self {
        Self {
            config,
            signer,
            published_jwks,
            subject_jwks,
            actor_jwks,
            client_jwks,
            replay: Arc::new(replay),
            // Default to in-process revocation; build_state_from_config swaps in
            // the configured (possibly shared/file) backend for production (#62).
            revocations: Arc::new(RevocationState::new(RevocationPolicy::in_memory())),
            metrics: Arc::new(MetricsState::default()),
        }
    }

    fn token_endpoint(&self) -> String {
        format!("{}/token", self.config.our_issuer.trim_end_matches('/'))
    }

    fn jwks_uri(&self) -> String {
        format!("{}/jwks", self.config.our_issuer.trim_end_matches('/'))
    }

    fn introspection_endpoint(&self) -> String {
        format!("{}/introspect", self.config.our_issuer.trim_end_matches('/'))
    }

    fn revocation_endpoint(&self) -> String {
        format!("{}/revoke", self.config.our_issuer.trim_end_matches('/'))
    }

    fn issuer_path(&self) -> Option<String> {
        let parsed = Url::parse(&self.config.our_issuer).ok()?;
        let path = parsed.path().trim_end_matches('/');
        (!path.is_empty()).then(|| path.to_string())
    }

    fn issuer_origin(&self) -> String {
        let Ok(parsed) = Url::parse(&self.config.our_issuer) else {
            return self.config.our_issuer.trim_end_matches('/').to_string();
        };
        let Some(host) = parsed.host_str() else {
            return self.config.our_issuer.trim_end_matches('/').to_string();
        };
        let mut origin = format!("{}://{}", parsed.scheme(), host);
        if let Some(port) = parsed.port() {
            origin.push(':');
            origin.push_str(&port.to_string());
        }
        origin
    }

    fn resource_identifier_for_metadata_path(&self, request_path: &str) -> String {
        let suffix =
            request_path.strip_prefix("/.well-known/oauth-protected-resource").unwrap_or("");
        let resource_path = suffix.trim_matches('/');
        if !resource_path.is_empty() {
            return format!("{}/{}", self.issuer_origin(), resource_path);
        }
        self.issuer_origin()
    }

    fn resource_metadata_url_for_resource_path(&self, request_path: &str) -> String {
        let resource_path = request_path.trim_matches('/');
        if resource_path.is_empty() {
            return format!("{}/.well-known/oauth-protected-resource", self.issuer_origin());
        }
        format!("{}/.well-known/oauth-protected-resource/{}", self.issuer_origin(), resource_path)
    }
}

/// Revocation deny-list boundary (#62). Wraps the shared `RevocationPolicy`
/// (in-memory or file-backed) so a token revoked on one replica is honored on
/// every replica that shares the backend directory. The token is hashed to a
/// stable key before it reaches the store.
struct RevocationState {
    policy: RevocationPolicy,
}

impl RevocationState {
    fn new(policy: RevocationPolicy) -> Self {
        Self { policy }
    }

    fn revoke(&self, token: &str, exp: i64, now: i64, max_seen: usize) -> Result<(), HttpError> {
        self.policy.revoke(&revocation_key(token), exp, now, max_seen).map_err(|_| {
            HttpError::service_unavailable("revocation store unavailable, retry shortly")
        })
    }

    fn is_revoked_or_unavailable(&self, token: &str, now: i64) -> bool {
        // Fail-closed: backend error → treat as revoked.
        self.policy.is_revoked_or_unavailable(&revocation_key(token), now)
    }
}

fn revocation_key(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sts-revocation-v1");
    hasher.update([0]);
    hasher.update(token.as_bytes());
    hex_lower(&hasher.finalize())
}

#[derive(Default)]
struct MetricsState {
    exchanges_minted: AtomicU64,
    exchanges_denied: AtomicU64,
    denials: Mutex<std::collections::BTreeMap<&'static str, u64>>,
    signing_algs: Mutex<std::collections::BTreeMap<(String, bool), u64>>,
}

impl MetricsState {
    fn record_exchange<T>(&self, result: &Result<T, HttpError>) {
        match result {
            Ok(_) => {
                self.exchanges_minted.fetch_add(1, Ordering::Relaxed);
            }
            Err(err) => {
                self.exchanges_denied.fetch_add(1, Ordering::Relaxed);
                if let Some(error) = err.error
                    && let Ok(mut denials) = self.denials.lock()
                {
                    *denials.entry(error).or_insert(0) += 1;
                }
            }
        }
    }

    fn record_signing(&self, decision: &SigningDecision) {
        if let Ok(mut signing_algs) = self.signing_algs.lock() {
            *signing_algs.entry((decision.alg.clone(), decision.pqc_fallback)).or_insert(0) += 1;
        }
    }

    fn render(&self, replay_cache_size: usize) -> String {
        let minted = self.exchanges_minted.load(Ordering::Relaxed);
        let denied = self.exchanges_denied.load(Ordering::Relaxed);
        let denials = self.denials.lock().map(|denials| denials.clone()).unwrap_or_default();
        let signing_algs =
            self.signing_algs.lock().map(|signing_algs| signing_algs.clone()).unwrap_or_default();
        let mut output = String::new();
        output.push_str(
            "# HELP sts_exchanges_total Total token exchange outcomes (minted = success, denied = any OAuth error)\n",
        );
        output.push_str("# TYPE sts_exchanges_total counter\n");
        output.push_str(&format!("sts_exchanges_total{{result=\"minted\"}} {minted}\n"));
        output.push_str(&format!("sts_exchanges_total{{result=\"denied\"}} {denied}\n"));
        output.push_str(
            "# HELP sts_denials_total Token exchange denials labelled by OAuth error code\n",
        );
        output.push_str("# TYPE sts_denials_total counter\n");
        for (error, count) in denials {
            output.push_str(&format!(
                "sts_denials_total{{error=\"{}\"}} {count}\n",
                escape_prometheus_label(error)
            ));
        }
        output.push_str(
            "# HELP sts_token_signing_alg_total Minted token signing algorithms selected by STS policy\n",
        );
        output.push_str("# TYPE sts_token_signing_alg_total counter\n");
        for ((alg, pqc_fallback), count) in signing_algs {
            output.push_str(&format!(
                "sts_token_signing_alg_total{{alg=\"{}\",pqc_fallback=\"{}\"}} {count}\n",
                escape_prometheus_label(&alg),
                pqc_fallback
            ));
        }
        output.push_str(
            "# HELP sts_replay_cache_size Unexpired jtis currently held in the active replay cache\n",
        );
        output.push_str("# TYPE sts_replay_cache_size gauge\n");
        output.push_str(&format!("sts_replay_cache_size {replay_cache_size}\n"));
        output
    }
}

fn escape_prometheus_label(value: &str) -> String {
    value.replace('\\', r"\\").replace('"', r#"\""#).replace('\n', r"\n")
}

/// Build the Axum router for the public STS endpoints.
///
/// RFC 8414 metadata, RFC 8693 token exchange, and JWKS publication are exposed
/// here; the route handlers call lower crates for policy, verification, replay,
/// and signing instead of reimplementing those rules in transport.
pub fn router(state: HttpState) -> Router {
    let mut app = Router::new()
        .route("/token", post(token).fallback(token_method_not_allowed))
        .route("/introspect", post(introspect).get(method_not_allowed))
        .route("/revoke", post(revoke).get(method_not_allowed))
        // Health endpoints (#207): /livez = process is up; /readyz gates on real
        // readiness (signing key + JWKS loaded) so k8s only routes to a usable pod.
        .route("/livez", get(livez))
        .route("/readyz", get(readyz))
        .route("/jwks", get(jwks))
        .route("/openapi.json", get(openapi))
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route("/mcp", any(protected_resource_challenge))
        .route("/{resource}/mcp", any(protected_resource_challenge))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata).post(method_not_allowed),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*resource}",
            get(protected_resource_metadata).post(method_not_allowed),
        );

    if state.config.enable_metrics {
        app = app.route("/metrics", get(metrics));
    }

    if let Some(path) = state.issuer_path() {
        app = app
            .route(&format!("{path}/token"), post(token).fallback(token_method_not_allowed))
            .route(&format!("{path}/introspect"), post(introspect).get(method_not_allowed))
            .route(&format!("{path}/revoke"), post(revoke).get(method_not_allowed))
            .route(&format!("{path}/jwks"), get(jwks))
            .route(&format!("/.well-known/oauth-authorization-server{path}"), get(metadata))
            .route(&format!("{path}/mcp"), any(protected_resource_challenge))
            .route(&format!("{path}/{{resource}}/mcp"), any(protected_resource_challenge))
            .route(
                &format!("/.well-known/oauth-protected-resource{path}"),
                get(protected_resource_metadata).post(method_not_allowed),
            );
    }

    app.with_state(state)
}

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
    let replay = build_replay_policy(&config)?;
    let revocation = build_revocation_policy(&config)?;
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

fn build_replay_policy(config: &RuntimeConfig) -> Result<ReplayPolicy, BootstrapError> {
    match &config.replay_backend {
        ReplayBackend::Memory => {
            Ok(ReplayPolicy::new(InMemoryReplayStore::new(config.max_seen_jti, 256)))
        }
        ReplayBackend::File { dir } => {
            Ok(ReplayPolicy::new(FileReplayStore::new(dir, config.max_seen_jti, 256)?))
        }
    }
}

fn build_revocation_policy(config: &RuntimeConfig) -> Result<RevocationPolicy, BootstrapError> {
    match &config.revocation_backend {
        RevocationBackend::Memory => Ok(RevocationPolicy::new(InMemoryRevocationStore::new())),
        RevocationBackend::File { dir } => {
            Ok(RevocationPolicy::new(FileRevocationStore::new(dir, config.max_seen_jti)?))
        }
    }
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

fn load_public_jwks_file(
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

async fn introspect(
    headers: HeaderMap,
    State(state): State<HttpState>,
    body: Bytes,
) -> Result<(HeaderMap, Json<serde_json::Value>), HttpError> {
    let form = parse_online_token_form(&headers, &body)?;
    let token = required_online_token(&form, state.config.max_token_len)?.to_string();
    let endpoint = state.introspection_endpoint();
    let claims = authenticate_online_client(&state, &form, &endpoint)?;
    record_client_assertion_replay(&state, &claims, unix_now())?;

    let response = introspection_response_for_token(&state, &token, unix_now());
    Ok((token_headers(), Json(response)))
}

async fn revoke(
    headers: HeaderMap,
    State(state): State<HttpState>,
    body: Bytes,
) -> Result<Response, HttpError> {
    let form = parse_online_token_form(&headers, &body)?;
    let token = required_online_token(&form, state.config.max_token_len)?.to_string();
    let endpoint = state.revocation_endpoint();
    let claims = authenticate_online_client(&state, &form, &endpoint)?;
    record_client_assertion_replay(&state, &claims, unix_now())?;

    if let Some(token_claims) = verified_sts_access_token(&state, &token, unix_now(), false) {
        // #57: RFC 7009 §2.1 — the AS "verifies whether the token was issued to
        // the client making the revocation request. If this validation fails, the
        // request is refused." Without this, any authenticated client can revoke
        // another client's token. The authenticated client is `claims.sub`; the
        // token's owning client is `token_claims.client_id`.
        if token_claims.client_id != claims.sub {
            return Err(HttpError::invalid_client(
                "token was not issued to the authenticated client",
            ));
        }
        state.revocations.revoke(
            &token,
            token_claims.exp,
            unix_now(),
            state.config.max_seen_jti,
        )?;
    }
    Ok((StatusCode::OK, token_headers()).into_response())
}

async fn token(
    headers: HeaderMap,
    State(state): State<HttpState>,
    body: Bytes,
) -> Result<(HeaderMap, Json<TokenResponse>), HttpError> {
    let metrics = state.metrics.clone();
    let result = token_inner(headers, state, body).await;
    metrics.record_exchange(&result);
    result
}

async fn token_inner(
    headers: HeaderMap,
    state: HttpState,
    body: Bytes,
) -> Result<(HeaderMap, Json<TokenResponse>), HttpError> {
    let form = parse_token_form(&headers, &body)?;
    let empty_actor_token_supplied = form.empty_actor_token_supplied;
    let request = form.into_exchange_request();
    validate_request_params(&request, state.config.max_token_len)?;
    let mode = effective_exchange_mode(&state.config, &request, empty_actor_token_supplied);
    let client_claims = authenticate_client_if_present(&state, &request, mode)?;
    let dpop_binding = validate_dpop_header(&headers, &state, unix_now())?;

    let expected_subject_audiences =
        state.config.expected_subject_aud.iter().cloned().collect::<Vec<_>>();
    let subject_claims = verify_subject_token(
        &request.subject_token,
        &state.subject_jwks,
        &state.config.idp_issuer,
        &expected_subject_audiences,
        state.config.clock_skew_leeway,
    )
    .map_err(|err| map_subject_verify_error(&err))?;

    let target = resolve_target_for_request(&request, &state)?;
    let scope = resolve_scope_for_request(&request, &state, &subject_claims, &target)?;
    let subject_sub = subject_claims
        .sub
        .clone()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| HttpError::invalid_grant("subject token missing sub"))?;
    let exchange = VerifiedExchange {
        subject_claims,
        subject_sub,
        target,
        scope,
        client_claims,
        dpop_binding,
    };

    match mode {
        EffectiveExchangeMode::Delegation => exchange_delegation(state, request, exchange),
        EffectiveExchangeMode::Impersonation => exchange_impersonation(state, request, exchange),
    }
}

/// Choose the `client_id` claim for a minted delegation token (#179).
///
/// RFC 8693 §4.3 / RFC 9068 §2.2: the minted `client_id` carries "the client
/// identifier of the OAuth 2.0 client that requested the token". When a
/// `client_assertion` authenticated a client, that client's subject is the
/// requesting client and MUST be used; otherwise (delegation with only an
/// actor_token and no separate client authentication) the actor is the closest
/// available requesting identity and is used as the fallback. The actor is
/// preserved independently in the `act.sub` claim in both cases.
fn delegation_client_id(authenticated_client_sub: Option<&str>, actor_sub: &str) -> String {
    authenticated_client_sub.unwrap_or(actor_sub).to_string()
}

fn exchange_delegation(
    state: HttpState,
    request: ExchangeRequest,
    exchange: VerifiedExchange,
) -> Result<(HeaderMap, Json<TokenResponse>), HttpError> {
    let client_authenticated = exchange.client_claims.is_some();
    let actor_token = request.actor_token.as_deref().ok_or_else(|| {
        if client_authenticated {
            HttpError::invalid_request("actor_token required for delegation")
        } else {
            HttpError::invalid_client(
                "no client authentication: send a client_assertion or an actor_token",
            )
        }
    })?;
    let actor_claims = verify_actor_token(&state, actor_token, &request.subject_token)?;
    validate_actor_identity(&state, &actor_claims)?;
    gate_may_act(&exchange.subject_claims, &actor_claims)?;
    let signing_decision = signing_decision_for_target(&state, &exchange.target)?;

    let now = unix_now();
    let prior_act = exchange.subject_claims.act.as_ref().map(act_claim_from_value).transpose()?;
    let act = build_act(actor_claims.sub.clone(), prior_act);
    let actor_jti =
        actor_claims.jti.as_deref().filter(|value| !value.trim().is_empty()).ok_or_else(|| {
            HttpError::invalid_client("actor_token jti must be a non-empty string")
        })?;
    state
        .replay
        .check_and_record(&format!("act:{}:{actor_jti}", actor_claims.sub), actor_claims.exp, now)
        .map_err(map_replay_error)?;
    if let Some(client_claims) = &exchange.client_claims {
        record_client_assertion_replay(&state, client_claims, now)?;
    }
    if let Some(binding) = &exchange.dpop_binding {
        record_dpop_replay(&state, binding, now)?;
    }

    let exp = [now + state.config.scoped_token_ttl, exchange.subject_claims.exp, actor_claims.exp]
        .into_iter()
        .min()
        .unwrap_or(now + state.config.scoped_token_ttl);
    // #179: the minted `client_id` must name the OAuth client that requested the
    // token (see delegation_client_id). The actor is always preserved in `act.sub`.
    let minted_client_id = delegation_client_id(
        exchange.client_claims.as_ref().map(|claims| claims.sub.as_str()),
        &actor_claims.sub,
    );
    let mut payload = build_scoped_payload(
        state.config.our_issuer.clone(),
        exchange.subject_sub,
        exchange.target,
        exchange.scope.clone(),
        now,
        exp,
        new_jti(),
        minted_client_id,
        Some(act),
        exchange.dpop_binding.as_ref().map(|binding| binding.jkt.clone()),
    );
    payload.auth_time = exchange.subject_claims.auth_time;
    payload.acr = exchange.subject_claims.acr.clone();
    payload.amr = exchange.subject_claims.amr.clone().unwrap_or_default();

    let access_token = state
        .signer
        .sign_claims(&payload)
        .map_err(|_| HttpError::server_error("internal error"))?;
    state.metrics.record_signing(&signing_decision);

    Ok((
        token_headers(),
        Json(TokenResponse {
            access_token,
            issued_token_type: ACCESS_TOKEN_TYPE.to_string(),
            token_type: token_type_for_sender(&exchange.dpop_binding).to_string(),
            expires_in: (exp - now).max(0),
            scope: exchange.scope,
            signing_alg_selected: signing_decision.alg,
            pqc_fallback: signing_decision.pqc_fallback,
            pqc_fallback_reason: signing_decision.pqc_fallback_reason.map(ToString::to_string),
        }),
    ))
}

fn exchange_impersonation(
    state: HttpState,
    request: ExchangeRequest,
    exchange: VerifiedExchange,
) -> Result<(HeaderMap, Json<TokenResponse>), HttpError> {
    if request.actor_token.is_some() {
        return Err(HttpError::invalid_client(
            "impersonation requires client_assertion, not actor_token",
        ));
    }
    let client_claims = exchange
        .client_claims
        .ok_or_else(|| HttpError::invalid_client("impersonation requires client_assertion"))?;
    let Some(policy_entry) = state.config.impersonation_policy.clients.get(&client_claims.sub)
    else {
        return Err(HttpError::invalid_request(format!(
            "impersonation not authorized for client {:?}",
            client_claims.sub
        )));
    };
    if !policy_entry.targets.allows(&exchange.target) {
        return Err(HttpError::invalid_target(format!(
            "impersonation to {:?} not authorized for client {:?}",
            exchange.target, client_claims.sub
        )));
    }
    if !policy_entry.subjects.allows(&exchange.subject_sub) {
        return Err(HttpError::invalid_request(format!(
            "impersonation of subject {:?} not authorized for client {:?}",
            exchange.subject_sub, client_claims.sub
        )));
    }
    // RFC 8693 §4.4: if the subject token carries a `may_act` claim, it names the
    // party the subject authorized to act on its behalf. In impersonation the
    // acting party IS the authenticated client, so the client must satisfy
    // `may_act` — otherwise the subject's explicit authorization is ignored.
    gate_may_act(&exchange.subject_claims, &client_claims)?;
    let signing_decision = signing_decision_for_target(&state, &exchange.target)?;

    let now = unix_now();
    record_client_assertion_replay(&state, &client_claims, now)?;
    if let Some(binding) = &exchange.dpop_binding {
        record_dpop_replay(&state, binding, now)?;
    }
    let exp = [now + state.config.scoped_token_ttl, exchange.subject_claims.exp, client_claims.exp]
        .into_iter()
        .min()
        .unwrap_or(now + state.config.scoped_token_ttl);
    let mut payload = build_scoped_payload(
        state.config.our_issuer.clone(),
        exchange.subject_sub,
        exchange.target,
        exchange.scope.clone(),
        now,
        exp,
        new_jti(),
        client_claims.sub.clone(),
        None,
        exchange.dpop_binding.as_ref().map(|binding| binding.jkt.clone()),
    );
    payload.auth_time = exchange.subject_claims.auth_time;
    payload.acr = exchange.subject_claims.acr.clone();
    payload.amr = exchange.subject_claims.amr.clone().unwrap_or_default();

    let access_token = state
        .signer
        .sign_claims(&payload)
        .map_err(|_| HttpError::server_error("internal error"))?;
    state.metrics.record_signing(&signing_decision);

    Ok((
        token_headers(),
        Json(TokenResponse {
            access_token,
            issued_token_type: ACCESS_TOKEN_TYPE.to_string(),
            token_type: token_type_for_sender(&exchange.dpop_binding).to_string(),
            expires_in: (exp - now).max(0),
            scope: exchange.scope,
            signing_alg_selected: signing_decision.alg,
            pqc_fallback: signing_decision.pqc_fallback,
            pqc_fallback_reason: signing_decision.pqc_fallback_reason.map(ToString::to_string),
        }),
    ))
}

fn validate_dpop_header(
    headers: &HeaderMap,
    state: &HttpState,
    now: i64,
) -> Result<Option<DpopBinding>, HttpError> {
    let mut proofs = headers.get_all(&DPOP_HEADER).iter();
    let Some(proof) = proofs.next() else {
        return Ok(None);
    };
    if proofs.next().is_some() {
        return Err(HttpError::invalid_dpop_proof("multiple DPoP header fields are not allowed"));
    }
    let proof = proof
        .to_str()
        .map_err(|_| HttpError::invalid_dpop_proof("DPoP proof missing or not a string"))?;
    validate_dpop_proof(DpopProofRequest {
        proof,
        htm: "POST",
        htu: &state.token_endpoint(),
        now,
        clock_skew_leeway: state.config.clock_skew_leeway,
    })
    .map(Some)
    .map_err(map_dpop_error)
}

fn record_dpop_replay(state: &HttpState, binding: &DpopBinding, now: i64) -> Result<(), HttpError> {
    state
        .replay
        .check_and_record(
            &dpop_replay_key(&binding.jkt, &binding.jti),
            binding.replay_expires_at,
            now,
        )
        .map_err(map_dpop_replay_error)
}

fn token_type_for_sender(binding: &Option<DpopBinding>) -> &'static str {
    if binding.is_some() { "DPoP" } else { "Bearer" }
}

fn authenticate_online_client(
    state: &HttpState,
    form: &OnlineTokenForm,
    endpoint: &str,
) -> Result<AssertionClaims, HttpError> {
    let request = ExchangeRequest {
        client_id: form.client_id.clone(),
        client_assertion: form.client_assertion.clone(),
        client_assertion_type: form.client_assertion_type.clone(),
        ..ExchangeRequest::default()
    };
    let has_client_auth = request.client_assertion.is_some()
        || request.client_assertion_type.is_some()
        || request.client_id.is_some();
    if !has_client_auth {
        return Err(HttpError::invalid_client("client_assertion required"));
    }
    for (field, value) in [
        ("client_assertion", request.client_assertion.as_ref()),
        ("client_assertion_type", request.client_assertion_type.as_ref()),
        ("client_id", request.client_id.as_ref()),
    ] {
        if value.is_some_and(|value| value.trim().is_empty()) {
            return Err(HttpError::invalid_client(format!("{field} present but empty")));
        }
    }
    validate_client_assertion_type(&request)?;
    let assertion = request
        .client_assertion
        .as_deref()
        .ok_or_else(|| HttpError::invalid_client("client_assertion required"))?;
    let endpoint = endpoint.to_string();
    let audiences = vec![state.config.our_issuer.clone(), endpoint];
    let key_binding_registry = key_binding_registry(state);
    let claims = verify_assertion_with_allowed_algs(
        assertion,
        &state.client_jwks,
        &state.config.inbound_assertion_algs,
        AssertionVerificationOptions {
            expected_issuer: &state.config.our_issuer,
            expected_audiences: &audiences,
            clock_skew_leeway: state.config.clock_skew_leeway,
            max_ttl: state.config.assertion_max_ttl,
            binding_subject_token: None,
            require_subject_binding: false,
            key_binding_registry: Some(&key_binding_registry),
        },
    )
    .map_err(|err| HttpError::invalid_client(err.message))?;
    if !state.config.client_ids.contains(&claims.sub) {
        return Err(HttpError::invalid_client(format!("client {:?} not permitted", claims.sub)));
    }
    if let Some(client_id) = request.client_id.as_deref()
        && client_id != claims.sub
    {
        return Err(HttpError::invalid_client(
            "client_id does not match the authenticated client_assertion",
        ));
    }
    client_assertion_jti(&claims)?;
    Ok(claims)
}

fn introspection_response_for_token(state: &HttpState, token: &str, now: i64) -> serde_json::Value {
    let Some(claims) = verified_sts_access_token(state, token, now, true) else {
        return serde_json::json!({"active": false});
    };
    let mut body = serde_json::Map::new();
    body.insert("active".to_string(), serde_json::Value::Bool(true));
    body.insert("iss".to_string(), claims.iss.into());
    body.insert("sub".to_string(), claims.sub.into());
    body.insert("aud".to_string(), claims.aud.into());
    body.insert("scope".to_string(), claims.scope.into());
    body.insert("exp".to_string(), claims.exp.into());
    body.insert("iat".to_string(), claims.iat.into());
    body.insert("client_id".to_string(), claims.client_id.into());
    if let Some(act) = claims.act
        && let Ok(value) = serde_json::to_value(act)
    {
        body.insert("act".to_string(), value);
    }
    if let Some(jkt) = claims.cnf_jkt {
        body.insert("cnf".to_string(), serde_json::json!({"jkt": jkt}));
    }
    serde_json::Value::Object(body)
}

/// RFC 7662 active-state checks for STS-issued self-contained access tokens.
fn verified_sts_access_token(
    state: &HttpState,
    token: &str,
    now: i64,
    check_revocation: bool,
) -> Option<sts_core::MintedClaims> {
    let verified = verify_claims_against_jwks_with_header::<sts_core::MintedClaims>(
        token,
        &state.published_jwks,
    )
    .ok()?;
    if verified.typ.as_deref() != Some("at+jwt") {
        return None;
    }
    let claims = verified.claims;
    if claims.iss != state.config.our_issuer {
        return None;
    }
    if !state.config.target_policy.targets.contains_key(&claims.aud) {
        return None;
    }
    if claims.sub.trim().is_empty()
        || claims.client_id.trim().is_empty()
        || claims.scope.trim().is_empty()
    {
        return None;
    }
    if claims.exp <= now || claims.iat > now + state.config.clock_skew_leeway {
        return None;
    }
    if check_revocation && state.revocations.is_revoked_or_unavailable(token, now) {
        return None;
    }
    Some(claims)
}

/// Resolve RFC 8693 delegation versus impersonation before caller authentication.
///
/// In `Both`, request shape is the dispatch signal: an `actor_token` selects
/// delegation, and its absence selects the private_key_jwt impersonation path.
fn effective_exchange_mode(
    config: &RuntimeConfig,
    request: &ExchangeRequest,
    empty_actor_token_supplied: bool,
) -> EffectiveExchangeMode {
    match config.token_exchange_mode {
        TokenExchangeMode::Delegation => EffectiveExchangeMode::Delegation,
        TokenExchangeMode::Impersonation => EffectiveExchangeMode::Impersonation,
        TokenExchangeMode::Both => {
            if request.actor_token.is_some() || empty_actor_token_supplied {
                EffectiveExchangeMode::Delegation
            } else {
                EffectiveExchangeMode::Impersonation
            }
        }
    }
}

/// Validate RFC 7523 private_key_jwt when any client-auth parameter is present.
///
/// This is intentionally stateless. Replay recording happens only after subject,
/// target, scope, actor/impersonation, and signing preconditions all pass.
fn authenticate_client_if_present(
    state: &HttpState,
    request: &ExchangeRequest,
    mode: EffectiveExchangeMode,
) -> Result<Option<AssertionClaims>, HttpError> {
    let has_client_auth = request.client_assertion.is_some()
        || request.client_assertion_type.is_some()
        || request.client_id.is_some();

    if mode == EffectiveExchangeMode::Impersonation {
        if request.actor_token.is_some() {
            return Err(HttpError::invalid_client(
                "impersonation requires client_assertion, not actor_token",
            ));
        }
        if !has_client_auth {
            return Err(HttpError::invalid_client("impersonation requires client_assertion"));
        }
    }

    if matches!(state.config.client_auth_policy, ClientAuthPolicy::PrivateKeyJwtRequired)
        && !has_client_auth
    {
        return Err(HttpError::invalid_client("client_assertion required by CLIENT_AUTH_POLICY"));
    }
    if !has_client_auth {
        return Ok(None);
    }

    for (field, value) in [
        ("client_assertion", request.client_assertion.as_ref()),
        ("client_assertion_type", request.client_assertion_type.as_ref()),
        ("client_id", request.client_id.as_ref()),
    ] {
        if value.is_some_and(|value| value.trim().is_empty()) {
            return Err(HttpError::invalid_client(format!("{field} present but empty")));
        }
    }

    validate_client_assertion_type(request)?;
    let assertion = request
        .client_assertion
        .as_deref()
        .ok_or_else(|| HttpError::invalid_client("client_assertion required"))?;
    let audiences = vec![state.config.our_issuer.clone(), state.token_endpoint()];
    let key_binding_registry = key_binding_registry(state);
    let claims = verify_assertion_with_allowed_algs(
        assertion,
        &state.client_jwks,
        &state.config.inbound_assertion_algs,
        AssertionVerificationOptions {
            expected_issuer: &state.config.our_issuer,
            expected_audiences: &audiences,
            clock_skew_leeway: state.config.clock_skew_leeway,
            max_ttl: state.config.assertion_max_ttl,
            binding_subject_token: None,
            require_subject_binding: false,
            key_binding_registry: Some(&key_binding_registry),
        },
    )
    .map_err(|err| HttpError::invalid_client(err.message))?;

    if !state.config.client_ids.contains(&claims.sub) {
        return Err(HttpError::invalid_client(format!("client {:?} not permitted", claims.sub)));
    }
    if let Some(client_id) = request.client_id.as_deref()
        && client_id != claims.sub
    {
        return Err(HttpError::invalid_client(
            "client_id does not match the authenticated client_assertion",
        ));
    }
    client_assertion_jti(&claims)?;
    if mode == EffectiveExchangeMode::Delegation && request.actor_token.is_none() {
        return Err(HttpError::invalid_request("actor_token required for delegation"));
    }
    Ok(Some(claims))
}

fn key_binding_registry(state: &HttpState) -> BTreeSet<String> {
    let mut identities = state.config.actor_ids.clone();
    identities.extend(state.config.client_ids.iter().cloned());
    identities
}

fn record_client_assertion_replay(
    state: &HttpState,
    claims: &AssertionClaims,
    now: i64,
) -> Result<(), HttpError> {
    let jti = client_assertion_jti(claims)?;
    state
        .replay
        .check_and_record(&format!("ca:{}:{jti}", claims.sub), claims.exp, now)
        .map_err(map_client_assertion_replay_error)
}

fn client_assertion_jti(claims: &AssertionClaims) -> Result<&str, HttpError> {
    claims
        .jti
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| HttpError::invalid_client("client_assertion jti must be a non-empty string"))
}

fn validate_request_params(
    request: &ExchangeRequest,
    max_token_len: usize,
) -> Result<(), HttpError> {
    if request.grant_type.is_empty() {
        return Err(HttpError::invalid_request("grant_type is required"));
    }
    if request.grant_type != TOKEN_EXCHANGE_GRANT_TYPE {
        return Err(HttpError::unsupported_grant_type(format!(
            "grant_type must be {TOKEN_EXCHANGE_GRANT_TYPE}"
        )));
    }
    if request.subject_token.is_empty() || request.subject_token_type.is_empty() {
        return Err(HttpError::invalid_request(
            "subject_token and subject_token_type are required",
        ));
    }
    if request.subject_token.len() > max_token_len {
        return Err(HttpError::invalid_request("subject_token too large"));
    }
    if let Some(actor_token) = &request.actor_token {
        if actor_token.is_empty() {
            return Err(HttpError::invalid_request("actor_token must be a non-empty string"));
        }
        if actor_token.len() > max_token_len {
            return Err(HttpError::invalid_request("actor_token too large"));
        }
        if request.actor_token_type.as_deref().unwrap_or("").is_empty() {
            return Err(HttpError::invalid_request(
                "actor_token_type required when actor_token is present",
            ));
        }
    }
    if request.actor_token_type.is_some() && request.actor_token.is_none() {
        return Err(HttpError::invalid_request("actor_token_type present without actor_token"));
    }
    if !is_supported_input_token_type(&request.subject_token_type) {
        return Err(HttpError::invalid_request(format!(
            "unsupported subject_token_type {}",
            request.subject_token_type
        )));
    }
    if let Some(actor_type) = &request.actor_token_type
        && !is_supported_input_token_type(actor_type)
    {
        return Err(HttpError::invalid_request(format!(
            "unsupported actor_token_type {actor_type}"
        )));
    }
    if let Some(requested_type) = &request.requested_token_type
        && !is_supported_requested_token_type(requested_type)
    {
        return Err(HttpError::invalid_request(format!(
            "unsupported requested_token_type {requested_type}"
        )));
    }
    for (field, value) in [
        ("scope", request.scope.as_ref()),
        ("audience", request.audience.as_ref()),
        ("resource", request.resource.as_ref()),
        ("client_assertion", request.client_assertion.as_ref()),
    ] {
        if let Some(value) = value
            && value.len() > max_token_len
        {
            return Err(HttpError::invalid_request(format!("{field} too large")));
        }
    }
    Ok(())
}

fn validate_client_assertion_type(request: &ExchangeRequest) -> Result<(), HttpError> {
    if request.client_assertion_type.as_deref() != Some(CLIENT_ASSERTION_TYPE) {
        return Err(HttpError::invalid_client(format!(
            "client_assertion_type must be {CLIENT_ASSERTION_TYPE}"
        )));
    }
    Ok(())
}

fn is_supported_input_token_type(value: &str) -> bool {
    matches!(value, ACCESS_TOKEN_TYPE | JWT_TOKEN_TYPE)
}

fn is_supported_requested_token_type(value: &str) -> bool {
    value == ACCESS_TOKEN_TYPE
}

fn verify_actor_token(
    state: &HttpState,
    actor_token: &str,
    subject_token: &str,
) -> Result<AssertionClaims, HttpError> {
    let audiences = vec![state.config.our_issuer.clone(), state.token_endpoint()];
    let key_binding_registry = key_binding_registry(state);
    verify_assertion_with_allowed_algs(
        actor_token,
        &state.actor_jwks,
        &state.config.inbound_assertion_algs,
        AssertionVerificationOptions {
            expected_issuer: &state.config.our_issuer,
            expected_audiences: &audiences,
            clock_skew_leeway: state.config.clock_skew_leeway,
            max_ttl: state.config.assertion_max_ttl,
            binding_subject_token: Some(subject_token),
            require_subject_binding: state.config.require_subject_binding,
            key_binding_registry: Some(&key_binding_registry),
        },
    )
    .map_err(|err| HttpError::invalid_client(err.message))
}

fn validate_actor_identity(
    state: &HttpState,
    actor_claims: &AssertionClaims,
) -> Result<(), HttpError> {
    if !state.config.actor_ids.contains(&actor_claims.sub) {
        return Err(HttpError::invalid_client(format!(
            "actor identity {:?} not permitted",
            actor_claims.sub
        )));
    }
    if actor_claims.iss != actor_claims.sub {
        return Err(HttpError::invalid_client("actor_token iss and sub must match"));
    }
    Ok(())
}

fn gate_may_act(
    subject_claims: &SubjectTokenClaims,
    actor_claims: &AssertionClaims,
) -> Result<(), HttpError> {
    let Some(may_act) = &subject_claims.may_act else {
        return Ok(());
    };
    let Some(may_act) = may_act.as_object() else {
        return Err(HttpError::invalid_request("may_act must be a JSON object"));
    };
    if may_act.is_empty() {
        return Err(HttpError::invalid_request("may_act present but empty: no actor authorized"));
    }
    if may_act.get("sub").and_then(|value| value.as_str()) != Some(actor_claims.sub.as_str()) {
        return Err(HttpError::invalid_request("may_act does not authorize this actor"));
    }
    if let Some(want_iss) = may_act.get("iss")
        && want_iss.as_str() != Some(actor_claims.iss.as_str())
    {
        return Err(HttpError::invalid_request("may_act issuer does not match this actor"));
    }
    Ok(())
}

fn resolve_target_for_request(
    request: &ExchangeRequest,
    state: &HttpState,
) -> Result<String, HttpError> {
    // #161: RFC 8693 §2.2.2 assigns `invalid_target` to both audience and resource
    // target-service errors. An empty audience is the same class of empty-target
    // condition as an empty resource and must use the same code.
    if request.audience.as_deref() == Some("") {
        return Err(HttpError::invalid_target("audience must not be empty"));
    }
    if request.resource.as_deref() == Some("") {
        return Err(HttpError::invalid_target("resource must not be empty"));
    }
    let target = resolve_target(request.audience.as_deref(), request.resource.as_deref())
        .map_err(map_core_error)?;
    if state.config.target_policy.get(&target).is_none() {
        return Err(HttpError::invalid_target(format!("unknown/forbidden target {target:?}")));
    }
    Ok(target)
}

fn signing_decision_for_target(
    state: &HttpState,
    target: &str,
) -> Result<SigningDecision, HttpError> {
    // The minted-token signing algorithm is selected only from deployment-owned
    // STS/target policy. RFC 8693 form inputs do not negotiate or override it.
    let policy =
        state.config.target_policy.get(target).ok_or_else(|| {
            HttpError::invalid_target(format!("unknown/forbidden target {target:?}"))
        })?;
    let alg = state.signer.alg().to_string();
    let alg_is_pqc = is_pqc_jws_alg(&alg);

    if !policy.accepted_token_signing_algs.is_empty()
        && !policy.accepted_token_signing_algs.contains(&alg)
    {
        return Err(HttpError::invalid_target(
            "target does not accept the configured token signing algorithm",
        ));
    }

    if policy.pqc_required && !alg_is_pqc {
        return Err(HttpError::invalid_target(
            "target requires PQC token signing but the runtime signer is non-PQC",
        ));
    }

    if state.config.pqc_preferred && alg_is_pqc && !state.config.pqc_preferred_algs.contains(&alg) {
        return Err(HttpError::invalid_target(
            "configured PQC token signing algorithm is not allowed by STS_PQC_PREFERRED_ALGS",
        ));
    }

    if state.config.pqc_preferred && !alg_is_pqc {
        if !state.config.allow_non_pqc {
            return Err(HttpError::invalid_target(
                "PQC token signing is preferred and non-PQC fallback is disabled",
            ));
        }
        // Non-PQC issuance under a PQC-preferred profile is observable by design;
        // this keeps fallback explicit and audit-visible instead of silent.
        return Ok(SigningDecision {
            alg,
            pqc_fallback: true,
            pqc_fallback_reason: Some("pqc_signer_not_selected"),
        });
    }

    Ok(SigningDecision { alg, pqc_fallback: false, pqc_fallback_reason: None })
}

fn resolve_scope_for_request(
    request: &ExchangeRequest,
    state: &HttpState,
    subject_claims: &SubjectTokenClaims,
    target: &str,
) -> Result<String, HttpError> {
    let policy =
        state.config.target_policy.get(target).ok_or_else(|| {
            HttpError::invalid_target(format!("unknown/forbidden target {target:?}"))
        })?;
    let allowed = join_scopes(&policy.allowed_scopes);
    let default_scope = join_scopes(&policy.default_scopes);
    // RFC 8693 §2.1: `scope` is OPTIONAL. When the client omits it, the AS issues
    // for its default scope for the target — it MUST NOT reject. Fallback chain
    // (#158): explicit request → configured default_scopes → the target's
    // allowed_scopes (the AS's default grant for that target). Previously, a
    // target with allowed_scopes but no default_scopes left requested_scope=None,
    // which downscoped to empty and errored invalid_scope on a spec-legal request.
    let requested_scope = request
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| (!default_scope.is_empty()).then_some(default_scope.as_str()))
        .or_else(|| (!allowed.is_empty()).then_some(allowed.as_str()));
    downscope(
        requested_scope,
        &allowed,
        subject_scope_string(subject_claims)?.as_deref(),
        state.config.subject_scope_bound_required,
    )
    .map_err(map_core_error)
}

fn subject_scope_string(claims: &SubjectTokenClaims) -> Result<Option<String>, HttpError> {
    let mut scopes = BTreeSet::new();
    if let Some(scope) = &claims.scope {
        scopes.extend(scope.split_whitespace().map(ToString::to_string));
    }
    match &claims.scp {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(scope)) => {
            scopes.extend(scope.split_whitespace().map(ToString::to_string));
        }
        Some(serde_json::Value::Array(values)) => {
            for value in values {
                let Some(scope) = value.as_str() else {
                    return Err(HttpError::invalid_request("malformed scope claim"));
                };
                scopes.extend(scope.split_whitespace().map(ToString::to_string));
            }
        }
        Some(_) => return Err(HttpError::invalid_request("malformed scope claim")),
    }
    Ok((!scopes.is_empty()).then(|| join_scopes(&scopes)))
}

fn map_core_error(err: sts_core::CoreError) -> HttpError {
    match err.kind {
        sts_core::CoreErrorKind::InvalidRequest => HttpError::invalid_request(err.message),
        sts_core::CoreErrorKind::InvalidClient => HttpError::invalid_client(err.message),
        sts_core::CoreErrorKind::InvalidTarget => HttpError::invalid_target(err.message),
        sts_core::CoreErrorKind::InvalidScope => HttpError::invalid_scope(err.message),
    }
}

fn map_subject_verify_error(err: &VerifyError) -> HttpError {
    // #216: RFC 8693 §2.2.1 — "if either the subject_token or actor_token are
    // invalid for any reason … the value of the error parameter MUST be the
    // invalid_request error code." A bad audience/issuer/lifetime/signature on the
    // subject token is exactly "subject_token invalid", so all of these map to
    // invalid_request (not invalid_grant, which §2.2.1 does not use here).
    match err.kind {
        VerifyErrorKind::InvalidAudience
        | VerifyErrorKind::InvalidIssuer
        | VerifyErrorKind::InvalidLifetime
        | VerifyErrorKind::InvalidToken
        | VerifyErrorKind::InvalidClaims => HttpError::invalid_request(err.message.clone()),
        _ => HttpError::invalid_request(err.message.clone()),
    }
}

fn map_replay_error(err: sts_replay::ReplayError) -> HttpError {
    match err.kind {
        ReplayErrorKind::InvalidRequest | ReplayErrorKind::ReplayDetected => {
            HttpError::invalid_request(err.message)
        }
        ReplayErrorKind::StoreFull => HttpError::service_unavailable(err.message),
    }
}

fn map_client_assertion_replay_error(err: sts_replay::ReplayError) -> HttpError {
    match err.kind {
        ReplayErrorKind::InvalidRequest => HttpError::invalid_client(err.message),
        ReplayErrorKind::ReplayDetected => {
            HttpError::invalid_client("client_assertion replay detected")
        }
        ReplayErrorKind::StoreFull => HttpError::service_unavailable(err.message),
    }
}

fn map_dpop_error(err: DpopError) -> HttpError {
    HttpError::invalid_dpop_proof(err.message)
}

fn map_dpop_replay_error(err: sts_replay::ReplayError) -> HttpError {
    match err.kind {
        ReplayErrorKind::InvalidRequest | ReplayErrorKind::ReplayDetected => {
            HttpError::invalid_dpop_proof("DPoP proof replay detected")
        }
        ReplayErrorKind::StoreFull => HttpError::service_unavailable(err.message),
    }
}

#[cfg(test)]
mod tests;
