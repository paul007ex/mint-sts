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
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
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
};
use sts_core::{
    ACCESS_TOKEN_TYPE, ActClaim, ExchangeRequest, TOKEN_EXCHANGE_GRANT_TYPE, build_act,
};
use sts_dpop::{
    DPOP_SIGNING_ALGS_SUPPORTED, DpopBinding, DpopError, DpopProofRequest, validate_dpop_proof,
};
use sts_exchange::{
    EffectiveExchangeMode, ExchangeError, ExchangeErrorKind, IssuedTokenPayloadInput,
    SigningDecision, StsEndpoints, actor_assertion_replay_key, assertion_audience_candidates,
    configured_exchange_mode, delegation_client_id, effective_exchange_mode, issued_token_exp,
    issued_token_payload, usable_issued_lifetime, validate_actor_identity,
    validate_impersonation_policy, validate_may_act, validate_request_params,
    validate_target_actor_binding, validate_target_client_binding,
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
#[cfg(feature = "redis-state")]
use sts_replay::{RedisReplayStore, RedisRevocationStore, RedisStateConfig, RedisTlsMaterial};
use sts_verify::{
    AssertionClaims, AssertionIssuerPolicy, AssertionVerificationOptions, SubjectTokenClaims,
    VerifyError, VerifyErrorKind, resolve_idp_jwks, verify_assertion_with_allowed_algs,
    verify_subject_token,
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
pub use metadata::{AuthorizationServerMetadata, HttpError, TokenResponse};
use metadata::{
    OnlineTokenForm, jwks, livez, metadata, method_not_allowed, metrics, openapi,
    parse_online_token_form, parse_token_form, readyz, required_online_token,
    token_method_not_allowed,
};
pub use router::router;
pub use state::HttpState;
use state::{RevocationState, VerifiedExchange};
use util::{
    act_claim_from_value, hex_lower, new_jti, public_cache_headers, token_headers, unix_now,
};

const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const X_CONTENT_TYPE_OPTIONS: HeaderName = HeaderName::from_static("x-content-type-options");
const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const DPOP_HEADER: HeaderName = HeaderName::from_static("dpop");
const METRICS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";
const CURATED_OPENAPI_JSON: &str = include_str!("../openapi.json");

#[cfg(test)]
use sts_core::JWT_TOKEN_TYPE;

#[cfg(test)]
mod tests;
