use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

/// The class of trust anchor being configured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustAnchorKind {
    Idp,
    Actor,
    Client,
}

impl fmt::Display for TrustAnchorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Idp => "idp",
            Self::Actor => "actor",
            Self::Client => "client",
        };
        f.write_str(value)
    }
}

/// A resolved trust-anchor source without doing network or file IO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchorRef {
    pub kind: TrustAnchorKind,
    pub issuer: Option<String>,
    pub jwks_url: Option<String>,
    pub jwks_file: Option<String>,
}

/// The verification policy for the three trust-anchor classes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationPlan {
    pub idp: TrustAnchorRef,
    pub actor: TrustAnchorRef,
    pub client: TrustAnchorRef,
}

/// Failure categories that the verification layer must preserve at the boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyErrorKind {
    InvalidIssuer,
    InvalidUrl,
    InvalidAnchor,
    AnchorCollision,
    InvalidToken,
    InvalidClaims,
    InvalidAudience,
    InvalidLifetime,
    KeyBindingMismatch,
    DiscoveryFailed,
    FetchFailed,
}

impl fmt::Display for VerifyErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self {
            Self::InvalidIssuer => "invalid_issuer",
            Self::InvalidUrl => "invalid_url",
            Self::InvalidAnchor => "invalid_anchor",
            Self::AnchorCollision => "anchor_collision",
            Self::InvalidToken => "invalid_token",
            Self::InvalidClaims => "invalid_claims",
            Self::InvalidAudience => "invalid_audience",
            Self::InvalidLifetime => "invalid_lifetime",
            Self::KeyBindingMismatch => "key_binding_mismatch",
            Self::DiscoveryFailed => "discovery_failed",
            Self::FetchFailed => "fetch_failed",
        };
        f.write_str(code)
    }
}

/// A stable verification-layer error for policy validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyError {
    pub kind: VerifyErrorKind,
    pub message: String,
}

impl VerifyError {
    pub fn new(kind: VerifyErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for VerifyError {}

/// The OIDC discovery payload we need for trust-anchor fetches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub jwks_uri: String,
}

/// JWT claims used for inbound subject-token verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectTokenClaims {
    pub iss: String,
    pub sub: Option<String>,
    pub aud: serde_json::Value,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub scp: Option<serde_json::Value>,
    pub exp: i64,
    pub nbf: Option<i64>,
    pub iat: Option<i64>,
    #[serde(default)]
    pub act: Option<serde_json::Value>,
    #[serde(default)]
    pub may_act: Option<serde_json::Value>,
    #[serde(default)]
    pub auth_time: Option<i64>,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub amr: Option<Vec<String>>,
}

/// JWT claims used for inbound actor/client assertion verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionClaims {
    pub iss: String,
    pub sub: String,
    pub aud: serde_json::Value,
    pub exp: i64,
    /// RFC 7523 §3 item 5: optional, but once present the token MUST NOT be
    /// accepted before this instant. Honored in the verify path (#175) to match
    /// the subject-token path, which already enforces `nbf`.
    #[serde(default)]
    pub nbf: Option<i64>,
    pub iat: Option<i64>,
    pub jti: Option<String>,
    #[serde(default)]
    pub sub_tok_hash: Option<String>,
}

/// Policy inputs for inbound actor/client assertion verification.
#[derive(Debug, Clone, Copy)]
pub struct AssertionVerificationOptions<'a> {
    pub expected_issuer: &'a str,
    pub expected_audiences: &'a [String],
    pub clock_skew_leeway: i64,
    pub max_ttl: i64,
    pub binding_subject_token: Option<&'a str>,
    pub require_subject_binding: bool,
    pub key_binding_registry: Option<&'a BTreeSet<String>>,
    pub issuer_policy: AssertionIssuerPolicy<'a>,
}

pub const LEGACY_ASSERTION_SIGNING_ALGS: &[&str] = &["RS256"];

/// Deployment profile for the assertion issuer/subject relationship.
#[derive(Debug, Clone, Copy, Default)]
pub enum AssertionIssuerPolicy<'a> {
    /// Existing self-issued client/actor assertion profile: `iss == sub`.
    #[default]
    SelfIssued,
    /// Trusted gateway actor assertion profile: `iss` is a configured gateway
    /// actor issuer and `sub` is the delegated actor subject.
    TrustedIssuer { issuer: &'a str, allowed_kids: &'a BTreeSet<String> },
}
