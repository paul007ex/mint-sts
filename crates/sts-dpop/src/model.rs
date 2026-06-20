use std::fmt;

/// Public DPoP signing algorithms that this verifier enforces.
///
/// The list is also suitable for RFC 8414 `dpop_signing_alg_values_supported`
/// because metadata must never advertise an algorithm that the verifier does
/// not actually accept.
pub const DPOP_SIGNING_ALGS_SUPPORTED: &[&str] =
    &["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA"];

/// Local anti-DoS cap for one compact DPoP proof.
pub const MAX_DPOP_PROOF_LEN: usize = 8_192;

/// Local anti-DoS cap for caller-controlled proof `jti` values.
pub const MAX_DPOP_JTI_LEN: usize = 128;

pub(crate) const PRIVATE_JWK_MEMBERS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

pub(crate) const DPOP_TYP: &str = "dpop+jwt";

/// Input needed to validate one DPoP proof.
#[derive(Debug, Clone, Copy)]
pub struct DpopProofRequest<'a> {
    pub proof: &'a str,
    pub htm: &'a str,
    pub htu: &'a str,
    pub now: i64,
    pub clock_skew_leeway: i64,
}

/// Sender-constraining data returned after stateless DPoP proof validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpopBinding {
    pub jkt: String,
    pub jti: String,
    pub iat: i64,
    pub replay_expires_at: i64,
}

/// RFC 9449 ES256 holder key used to generate token-endpoint DPoP proofs.
#[derive(Clone)]
pub struct DpopHolderKey {
    pub(crate) signing_key: p256::ecdsa::SigningKey,
    pub(crate) x: String,
    pub(crate) y: String,
    pub(crate) d: String,
    pub(crate) jkt: String,
}

/// Generated holder-key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedDpopHolderKey {
    pub private_jwk_json: String,
    pub public_jkt: String,
}

/// Input required to create one DPoP proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpopProofBuild {
    pub htm: String,
    pub htu: String,
    pub iat: i64,
    pub jti: String,
}

/// DPoP validation failure category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpopErrorKind {
    InvalidProof,
}

impl fmt::Display for DpopErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProof => f.write_str("invalid_dpop_proof"),
        }
    }
}

/// Stable DPoP-layer error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpopError {
    pub kind: DpopErrorKind,
    pub message: String,
}

impl DpopError {
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self { kind: DpopErrorKind::InvalidProof, message: message.into() }
    }
}

impl fmt::Display for DpopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for DpopError {}
