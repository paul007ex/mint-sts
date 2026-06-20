#![forbid(unsafe_code)]

//! Runtime configuration and target-policy loading for `QuMint STS`.
//!
//! This crate owns env parsing and deployment-owned authorization data loading.
//! It is intentionally side-effect free at import time; callers opt into loading
//! by invoking [`RuntimeConfig::from_env`] or [`load_target_policy_from_env`].

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

mod helpers;
mod policy;

use helpers::*;
pub use policy::load_target_policy_from_env;

const DEFAULT_ISSUER: &str = "http://localhost:8888/";
const DEFAULT_KID: &str = "qumint-sts-key-1";
const DEFAULT_SECRETS_DIR: &str = "./secrets";
const DEFAULT_HTTP_ADDR: &str = "127.0.0.1:8888";
const DEFAULT_CLOCK_SKEW_LEEWAY: i64 = 30;
const DEFAULT_SCOPED_TOKEN_TTL: i64 = 300;
const DEFAULT_JWKS_CACHE_MAX_AGE: i64 = 300;
const DEFAULT_ASSERTION_MAX_TTL: i64 = 300;
const DEFAULT_MAX_SEEN_JTI: usize = 100_000;
const DEFAULT_MAX_TOKEN_LEN: usize = 8_192;
pub const DEFAULT_STS_SIGNING_ALG: &str = "ML-DSA-65";
const DEFAULT_PQC_PREFERRED_ALGS: &str = "ML-DSA-65,ML-DSA-87,ML-DSA-44";
const DEFAULT_PQC_PREFERRED: bool = true;
const DEFAULT_INBOUND_ASSERTION_ALG: &str = "ML-DSA-65";
const DEFAULT_INBOUND_PQC_PREFERRED: bool = true;

/// Stable configuration failure categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigErrorKind {
    MissingEnv,
    InvalidValue,
    InvalidJson,
    InvalidPolicy,
    NotFound,
}

impl fmt::Display for ConfigErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self {
            Self::MissingEnv => "missing_env",
            Self::InvalidValue => "invalid_value",
            Self::InvalidJson => "invalid_json",
            Self::InvalidPolicy => "invalid_policy",
            Self::NotFound => "not_found",
        };
        f.write_str(code)
    }
}

/// Stable config error with a narrow boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub kind: ConfigErrorKind,
    pub key: Option<String>,
    pub message: String,
}

impl ConfigError {
    pub fn new(kind: ConfigErrorKind, key: Option<String>, message: impl Into<String>) -> Self {
        Self { kind, key, message: message.into() }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.key {
            Some(key) => write!(f, "{}({key}): {}", self.kind, self.message),
            None => write!(f, "{}: {}", self.kind, self.message),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Exchange profile selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenExchangeMode {
    Delegation,
    Impersonation,
    Both,
}

/// Client-auth policy selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientAuthPolicy {
    Auto,
    PrivateKeyJwtRequired,
    ActorTokenAllowed,
}

/// Replay storage backend selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplayBackend {
    Memory,
    File { dir: PathBuf },
}

/// Revocation deny-list backend selection (#62). Mirrors `ReplayBackend`: a
/// shared (file) backend lets a token revoked on one replica be honored on all.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevocationBackend {
    Memory,
    File { dir: PathBuf },
}

/// Policy rows for a single target audience.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetPolicyEntry {
    /// Scopes this target can receive after downscoping.
    pub allowed_scopes: BTreeSet<String>,
    /// Default scopes used when the exchange request omits `scope`.
    pub default_scopes: BTreeSet<String>,
    /// Minted access-token JWS algorithms this downstream target can verify.
    pub accepted_token_signing_algs: BTreeSet<String>,
    /// Require a PQC minted-token signing algorithm for this target.
    pub pqc_required: bool,
}

/// Deny-by-default target policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TargetPolicy {
    pub targets: BTreeMap<String, TargetPolicyEntry>,
}

impl TargetPolicy {
    pub fn empty() -> Self {
        Self { targets: BTreeMap::new() }
    }

    pub fn get(&self, audience: &str) -> Option<&TargetPolicyEntry> {
        self.targets.get(audience)
    }
}

/// Per-client impersonation authorization policy.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ImpersonationPolicy {
    pub clients: BTreeMap<String, ImpersonationPolicyEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpersonationPolicyEntry {
    pub targets: ImpersonationSelector,
    pub subjects: ImpersonationSelector,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImpersonationSelector {
    Any,
    Values(BTreeSet<String>),
}

impl ImpersonationSelector {
    pub fn allows(&self, value: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Values(values) => values.contains(value),
        }
    }
}

/// Raw configuration source.
#[derive(Debug, Clone, Default)]
pub struct ConfigSource {
    values: BTreeMap<String, String>,
}

impl ConfigSource {
    /// Snapshot the current process environment into a stable source map.
    ///
    /// This keeps config parsing side-effect free at the call site while still
    /// allowing the runtime to load from env when explicitly asked.
    pub fn from_env() -> Self {
        Self { values: env::vars().collect() }
    }

    /// Build a source map from explicit key/value pairs for tests and harnesses.
    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let values = pairs.into_iter().map(|(k, v)| (k.into(), v.into())).collect();
        Self { values }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.values.get(key).map(String::as_str)
    }
}

/// Full runtime configuration for the Rust STS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeConfig {
    pub idp_issuer: String,
    pub expected_subject_aud: BTreeSet<String>,
    pub our_issuer: String,
    pub our_kid: String,
    pub sts_secrets_dir: PathBuf,
    pub obo_sts_key_file: PathBuf,
    pub idp_jwks_file: Option<PathBuf>,
    pub idp_jwks_uri: Option<String>,
    pub actor_jwks_file: PathBuf,
    pub client_jwks_file: PathBuf,
    pub obo_sts_extra_jwks_file: Option<PathBuf>,
    pub actor_ids: BTreeSet<String>,
    pub actor_id: String,
    pub client_ids: BTreeSet<String>,
    pub token_exchange_mode: TokenExchangeMode,
    pub client_auth_policy: ClientAuthPolicy,
    pub impersonation_policy: ImpersonationPolicy,
    pub target_policy: TargetPolicy,
    pub sts_signing_alg: String,
    /// Prefer PQC token signing when target policy and runtime signer allow it.
    pub pqc_preferred: bool,
    /// Permit explicit non-PQC fallback under a PQC-preferred profile.
    pub allow_non_pqc: bool,
    /// PQC algorithms allowed by this STS profile, in preference order.
    pub pqc_preferred_algs: Vec<String>,
    /// Prefer PQC verification for inbound actor and client JWT assertions.
    pub inbound_pqc_preferred: bool,
    /// Permit explicit non-PQC inbound actor/client JWT assertions.
    pub allow_non_pqc_inbound: bool,
    /// Actor/client assertion JWS algorithms accepted by the verifier.
    pub inbound_assertion_algs: Vec<String>,
    pub sts_signing_provider: String,
    pub sts_signing_public_jwks_file: Option<PathBuf>,
    pub mock_external_signer_key_file: Option<PathBuf>,
    pub clock_skew_leeway: i64,
    pub scoped_token_ttl: i64,
    pub jwks_cache_max_age: i64,
    pub assertion_max_ttl: i64,
    pub max_seen_jti: usize,
    pub replay_backend: ReplayBackend,
    pub revocation_backend: RevocationBackend,
    pub max_token_len: usize,
    pub require_subject_binding: bool,
    pub subject_scope_bound_required: bool,
    pub allow_insecure_jwks: bool,
    pub allow_insecure_actor_jwks: bool,
    pub allow_insecure_client_jwks: bool,
    pub allow_insecure_key_file: bool,
    pub allow_insecure_http_bind: bool,
    pub actor_jwks_sha256: Option<String>,
    pub client_jwks_sha256: Option<String>,
    pub http_addr: String,
    pub enable_metrics: bool,
    pub log_format_json: bool,
    pub log_level: String,
    pub audit_hash_chain: bool,
}

impl RuntimeConfig {
    /// Load the runtime config from the live process environment.
    ///
    /// This is the production entry point; it validates the IdP issuer,
    /// subject audience, actor/client trust knobs, target policy, and replay /
    /// token-lifetime controls before the HTTP layer starts.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_source(&ConfigSource::from_env())
    }

    /// Load the runtime config from an explicit source map.
    ///
    /// Tests use this to avoid mutating process env; production uses
    /// [`RuntimeConfig::from_env`].
    pub fn from_source(source: &ConfigSource) -> Result<Self, ConfigError> {
        let idp_issuer = require_issuer(source)?;
        let expected_subject_aud = require_expected_aud(source)?;
        let sts_secrets_dir = PathBuf::from(
            source
                .get("STS_SECRETS_DIR")
                .map(str::to_string)
                .unwrap_or_else(|| default_secrets_dir().display().to_string()),
        );
        let actor_jwks_file = PathBuf::from(
            source
                .get("ACTOR_JWKS_FILE")
                .map(str::to_string)
                .unwrap_or_else(|| sts_secrets_dir.join("actor_jwks.json").display().to_string()),
        );
        let obo_sts_key_file =
            PathBuf::from(source.get("OBO_STS_KEY_FILE").map(str::to_string).unwrap_or_else(
                || sts_secrets_dir.join("obo_sts_private_key.json").display().to_string(),
            ));
        let idp_jwks_file = source
            .get("IDP_JWKS_FILE")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        let idp_jwks_uri = source
            .get("IDP_JWKS_URI")
            .or_else(|| source.get("OKTA_JWKS_URL"))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToString::to_string);
        let client_jwks_file = PathBuf::from(
            source
                .get("CLIENT_JWKS_FILE")
                .map(str::to_string)
                .unwrap_or_else(|| actor_jwks_file.display().to_string()),
        );
        let obo_sts_extra_jwks_file = source
            .get("OBO_STS_EXTRA_JWKS_FILE")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);

        let actor_ids = parse_actor_ids(source)?;
        let actor_id = source
            .get("GATEWAY_ACTOR_ID")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| actor_ids.iter().next().cloned().unwrap_or_default());
        if actor_id.is_empty() {
            return Err(ConfigError::new(
                ConfigErrorKind::MissingEnv,
                Some("ACTOR_IDS".to_string()),
                "no actor identities configured",
            ));
        }

        let client_ids = parse_client_ids(source, &actor_ids);

        let inbound_pqc_preferred =
            parse_bool(source, "STS_INBOUND_PQC_PREFERRED", DEFAULT_INBOUND_PQC_PREFERRED);
        let allow_non_pqc_inbound = parse_allow_non_pqc_inbound(source, inbound_pqc_preferred);
        let inbound_assertion_algs =
            parse_inbound_assertion_algs(source, inbound_pqc_preferred, allow_non_pqc_inbound)?;

        Ok(Self {
            idp_issuer,
            expected_subject_aud,
            our_issuer: validate_issuer(
                source.get("OBO_STS_ISSUER").unwrap_or(DEFAULT_ISSUER),
                "OBO_STS_ISSUER",
            )?,
            our_kid: source
                .get("STS_SIGNING_KID")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or(DEFAULT_KID)
                .to_string(),
            sts_secrets_dir,
            obo_sts_key_file,
            idp_jwks_file,
            idp_jwks_uri,
            actor_jwks_file,
            client_jwks_file,
            obo_sts_extra_jwks_file,
            actor_ids,
            actor_id,
            client_ids,
            token_exchange_mode: parse_token_exchange_mode(source)?,
            client_auth_policy: parse_client_auth_policy(source)?,
            impersonation_policy: policy::parse_impersonation_policy(source)?,
            target_policy: policy::load_target_policy_from_source(source)?,
            sts_signing_alg: source
                .get("STS_SIGNING_ALG")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .unwrap_or(DEFAULT_STS_SIGNING_ALG)
                .to_string(),
            pqc_preferred: parse_bool(source, "STS_PQC_PREFERRED", DEFAULT_PQC_PREFERRED),
            allow_non_pqc: parse_allow_non_pqc(source),
            pqc_preferred_algs: parse_pqc_preferred_algs(source)?,
            inbound_pqc_preferred,
            allow_non_pqc_inbound,
            inbound_assertion_algs,
            sts_signing_provider: source
                .get("STS_SIGNING_PROVIDER")
                .unwrap_or("file")
                .trim()
                .to_ascii_lowercase(),
            sts_signing_public_jwks_file: source
                .get("STS_SIGNING_PUBLIC_JWKS_FILE")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
            mock_external_signer_key_file: source
                .get("STS_MOCK_EXTERNAL_SIGNER_KEY_FILE")
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from),
            clock_skew_leeway: parse_env_int(
                source,
                "CLOCK_SKEW_LEEWAY",
                DEFAULT_CLOCK_SKEW_LEEWAY,
                Some(0),
                None,
            )?,
            scoped_token_ttl: parse_env_int(
                source,
                "SCOPED_TOKEN_TTL",
                DEFAULT_SCOPED_TOKEN_TTL,
                Some(1),
                Some(3600),
            )?,
            jwks_cache_max_age: parse_env_int(
                source,
                "JWKS_CACHE_MAX_AGE",
                DEFAULT_JWKS_CACHE_MAX_AGE,
                Some(0),
                None,
            )?,
            assertion_max_ttl: parse_env_int(
                source,
                "ASSERTION_MAX_TTL",
                DEFAULT_ASSERTION_MAX_TTL,
                Some(1),
                None,
            )?,
            max_seen_jti: parse_env_usize(
                source,
                "MAX_SEEN_JTI",
                DEFAULT_MAX_SEEN_JTI,
                Some(1),
                None,
            )?,
            replay_backend: parse_replay_backend(source)?,
            revocation_backend: parse_revocation_backend(source)?,
            max_token_len: parse_env_usize(
                source,
                "MAX_TOKEN_LEN",
                DEFAULT_MAX_TOKEN_LEN,
                Some(1),
                None,
            )?,
            require_subject_binding: parse_bool(source, "REQUIRE_SUBJECT_BINDING", true),
            subject_scope_bound_required: parse_bool(source, "SUBJECT_SCOPE_BOUND_REQUIRED", false),
            allow_insecure_jwks: parse_bool(source, "ALLOW_INSECURE_JWKS", false),
            allow_insecure_actor_jwks: parse_bool(source, "ALLOW_INSECURE_ACTOR_JWKS", false),
            allow_insecure_client_jwks: parse_bool_with_fallback(
                source,
                "ALLOW_INSECURE_CLIENT_JWKS",
                "ALLOW_INSECURE_ACTOR_JWKS",
                false,
            ),
            allow_insecure_key_file: parse_bool(source, "ALLOW_INSECURE_KEY_FILE", false),
            allow_insecure_http_bind: parse_bool(source, "ALLOW_INSECURE_HTTP_BIND", false),
            actor_jwks_sha256: source
                .get("ACTOR_JWKS_SHA256")
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToString::to_string),
            client_jwks_sha256: source
                .get("CLIENT_JWKS_SHA256")
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(ToString::to_string)
                .or_else(|| {
                    source
                        .get("ACTOR_JWKS_SHA256")
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(ToString::to_string)
                }),
            http_addr: source.get("STS_HTTP_ADDR").unwrap_or(DEFAULT_HTTP_ADDR).trim().to_string(),
            enable_metrics: parse_bool(source, "STS_ENABLE_METRICS", false),
            log_format_json: parse_bool(source, "LOG_FORMAT_JSON", false)
                || source.get("LOG_FORMAT").is_some_and(|v| v.trim().eq_ignore_ascii_case("json")),
            log_level: parse_log_level(source),
            audit_hash_chain: parse_bool(source, "STS_AUDIT_HASH_CHAIN", false),
        })
    }
}
#[cfg(test)]
mod tests;
