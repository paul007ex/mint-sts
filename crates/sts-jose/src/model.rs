use std::fmt;

use serde::{Deserialize, Serialize};
use sts_core::MintedClaims;

pub const DEFAULT_STS_SIGNING_ALG: &str = "ML-DSA-65";

/// The signing backend requested by policy/config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendSelection {
    Classical,
    RequestedPqc(String),
}

impl BackendSelection {
    pub fn parse(value: &str) -> Self {
        let trimmed = value.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "" => Self::RequestedPqc(DEFAULT_STS_SIGNING_ALG.to_string()),
            "classical" | "rs256" => Self::Classical,
            other if other.starts_with("ml-dsa") || other.starts_with("pqc") => {
                Self::RequestedPqc(trimmed.to_string())
            }
            other => Self::RequestedPqc(other.to_string()),
        }
    }
}

/// Fail-closed selection error categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoseErrorKind {
    InvalidKey,
    UnsupportedAlgorithm,
    InvalidClaims,
    VerificationFailed,
    InvalidCompactJws,
}

impl fmt::Display for JoseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self {
            Self::InvalidKey => "invalid_key",
            Self::UnsupportedAlgorithm => "unsupported_algorithm",
            Self::InvalidClaims => "invalid_claims",
            Self::VerificationFailed => "verification_failed",
            Self::InvalidCompactJws => "invalid_compact_jws",
        };
        f.write_str(code)
    }
}

/// Stable JOSE-layer error with a narrow boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoseError {
    pub kind: JoseErrorKind,
    pub message: String,
}

impl JoseError {
    pub fn new(kind: JoseErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }
}

impl fmt::Display for JoseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for JoseError {}

/// A public JWK representing the active signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicJwk {
    pub kty: String,
    pub kid: String,
    #[serde(default = "default_jwk_use")]
    #[serde(rename = "use")]
    pub use_: String,
    #[serde(default = "default_jwk_alg")]
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    #[serde(default, rename = "pub", skip_serializing_if = "Option::is_none")]
    pub pub_: Option<String>,
}

/// The JWKS document published by the STS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<PublicJwk>,
}

impl JwksDocument {
    pub fn new(keys: Vec<PublicJwk>) -> Self {
        Self { keys }
    }
}

fn default_jwk_use() -> String {
    "sig".to_string()
}

fn default_jwk_alg() -> String {
    "RS256".to_string()
}

/// Deserialized claims plus the protected-header key id selected for verification.
///
/// This performs **signature verification only** against the provided JWKS.
/// Callers MUST still validate expiry (`exp`), audience (`aud`), issuer (`iss`),
/// and any domain-specific claim constraints after deserialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedJws<T> {
    pub claims: T,
    pub alg: String,
    pub kid: String,
    pub typ: Option<String>,
}

/// Decoded public RSA JWK components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedRsaPublicKey {
    pub n: Vec<u8>,
    pub e: Vec<u8>,
}

/// Decoded public AKP JWK components for RFC 9964 ML-DSA keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedAkpPublicKey {
    pub algorithm: MlDsaAlgorithm,
    pub public_key: Vec<u8>,
}

/// RFC 9964 ML-DSA algorithms this crate can model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaAlgorithm {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaAlgorithm {
    pub fn jose_alg(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    pub fn from_jose_alg(value: &str) -> Option<Self> {
        match value {
            "ML-DSA-44" => Some(Self::MlDsa44),
            "ML-DSA-65" => Some(Self::MlDsa65),
            "ML-DSA-87" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    pub fn from_selector(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ml-dsa-44" | "mldsa44" => Some(Self::MlDsa44),
            "ml-dsa-65" | "mldsa65" => Some(Self::MlDsa65),
            "ml-dsa-87" | "mldsa87" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    pub fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    #[cfg(feature = "pqc-openssl-unstable")]
    pub(crate) fn key_type(self) -> openssl::pkey::KeyType {
        match self {
            Self::MlDsa44 => openssl::pkey::KeyType::ML_DSA_44,
            Self::MlDsa65 => openssl::pkey::KeyType::ML_DSA_65,
            Self::MlDsa87 => openssl::pkey::KeyType::ML_DSA_87,
        }
    }
}

/// The crypto/signing surface the STS needs from the JOSE backend.
pub trait JoseSigner: Send + Sync {
    fn alg(&self) -> &'static str;
    fn sign_claims(&self, claims: &MintedClaims) -> Result<String, JoseError>;
    fn public_jwks(&self) -> JwksDocument;
    fn verify_claims(&self, token: &str) -> Result<MintedClaims, JoseError>;
}

/// Minimal provider boundary for external RS256 key custody.
///
/// The JOSE crate owns compact-JWS serialization and public JWKS verification.
/// Providers receive only the JWS signing input bytes and return the raw RS256
/// signature bytes. Real KMS/HSM providers can implement this trait without
/// exposing private key material to HTTP or token-policy crates.
pub trait ExternalRs256SignerProvider: Send + Sync {
    fn sign_rs256(&self, signing_input: &[u8]) -> Result<Vec<u8>, JoseError>;
}

/// Minimal provider boundary for external ML-DSA key custody.
///
/// The provider owns the private operation. The JOSE crate still owns compact
/// JWS serialization, public JWKS verification, and fail-closed algorithm
/// checks so HTTP/token code never handles private ML-DSA seed material.
#[cfg(feature = "pqc-openssl-unstable")]
pub trait ExternalMlDsaSignerProvider: Send + Sync {
    fn algorithm(&self) -> MlDsaAlgorithm;
    fn sign_mldsa(&self, signing_input: &[u8]) -> Result<Vec<u8>, JoseError>;
}

/// Return the linked OpenSSL version when the PQC OpenSSL backend is compiled.
pub fn openssl_version_text() -> Option<String> {
    #[cfg(feature = "pqc-openssl-unstable")]
    {
        Some(openssl::version::version().to_string())
    }
    #[cfg(not(feature = "pqc-openssl-unstable"))]
    {
        None
    }
}

/// Return true when the JOSE `alg` identifies an ML-DSA JWS algorithm.
pub fn is_pqc_jws_alg(alg: &str) -> bool {
    MlDsaAlgorithm::from_jose_alg(alg).is_some()
}

/// Algorithms accepted by compact-JWS verification in this build.
pub fn supported_jws_signing_algs() -> Vec<String> {
    #[cfg(feature = "pqc-openssl-unstable")]
    {
        let mut algs = vec!["RS256".to_string()];
        algs.extend(
            [MlDsaAlgorithm::MlDsa44, MlDsaAlgorithm::MlDsa65, MlDsaAlgorithm::MlDsa87]
                .into_iter()
                .map(|algorithm| algorithm.jose_alg().to_string()),
        );
        algs
    }
    #[cfg(not(feature = "pqc-openssl-unstable"))]
    {
        vec!["RS256".to_string()]
    }
}
