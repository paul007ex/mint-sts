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

mod bootstrap;
mod exchange;
mod metadata;
mod router;
mod state;
mod util;

pub use bootstrap::{
    BootstrapError, bootstrap_check_from_env, bootstrap_check_from_source, build_state_from_config,
    build_state_from_env, build_state_from_source, load_public_jwks_file, serve_from_env,
};
use exchange::{introspect, revoke, token};
pub use metadata::{
    AuthorizationServerMetadata, HttpError, ProtectedResourceMetadata, TokenResponse,
};
use metadata::{
    OnlineTokenForm, jwks, livez, metadata, method_not_allowed, metrics, openapi,
    parse_online_token_form, parse_token_form, protected_resource_challenge,
    protected_resource_metadata, readyz, required_online_token, token_method_not_allowed,
};
pub use router::router;
use state::{
    EffectiveExchangeMode, MetricsState, RevocationState, SigningDecision, VerifiedExchange,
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

#[cfg(test)]
mod tests;
