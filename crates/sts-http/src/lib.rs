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

#[cfg(test)]
mod tests;
