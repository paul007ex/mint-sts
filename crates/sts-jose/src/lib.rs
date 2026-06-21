#![forbid(unsafe_code)]

//! JOSE/JWK/JWKS, signing, and backend-selection crate for `qumint-sts`.
//!
//! This crate owns the signing surface and fail-closed backend selection. The
//! default backend is RFC 9964 ML-DSA-65 when the default PQC feature is built.
//! Classical RS256 remains available only through explicit selection and a PQC
//! selection never falls back to RS256.

use std::fmt;
#[cfg(feature = "pqc-openssl-unstable")]
use std::sync::Arc;

#[cfg(feature = "pqc-openssl-unstable")]
use aws_lc_rs::rand::SecureRandom;
use aws_lc_rs::rand::SystemRandom;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use openssl::pkey::{PKey, Private, Public};
use openssl::sign::Signer as OpenSslSigner;
use serde::{Deserialize, Serialize};
use sts_core::MintedClaims;

mod backend;
mod external_rs256;
mod model;
mod public_key;
mod rsa_key;
mod rsa_signer;
mod verification;
pub(crate) use backend::ensure_classical_backend;
pub use backend::resolve_backend;
#[cfg(feature = "pqc-openssl-unstable")]
use backend::selected_pqc_algorithm;
pub use external_rs256::{ExternalRs256JoseSigner, MockExternalRs256Provider};
pub use model::{
    BackendSelection, DEFAULT_STS_SIGNING_ALG, DecodedAkpPublicKey, DecodedRsaPublicKey,
    ExternalMlDsaSignerProvider, ExternalRs256SignerProvider, JoseError, JoseErrorKind, JoseSigner,
    JwksDocument, MlDsaAlgorithm, PublicJwk, VerifiedJws, is_pqc_jws_alg, openssl_version_text,
    supported_jws_signing_algs,
};
#[cfg(feature = "pqc-openssl-unstable")]
use public_key::akp_jwk_thumbprint;
pub use public_key::{
    akp_public_key_from_jwk, rsa_public_key_bits_from_jwk, rsa_public_key_from_jwk,
    validate_public_jwk,
};
pub(crate) use public_key::{
    decode_compact_segment, decode_jwk_component, decode_jwk_octets, rsa_jwk_thumbprint,
    rsa_modulus_bits, validate_public_components,
};
pub(crate) use rsa_key::{
    PrivateRsaJwk, normalize_rsa_private_key_der, private_jwk_json_from_pkcs8_der,
    rsa_private_jwk_to_pkcs1_der,
};
pub use rsa_signer::{GeneratedRsaKey, RsaJoseSigner};
pub(crate) use verification::{
    decode_compact_jws_header, map_jwt_encode_error, map_jwt_key_error, parse_compact_jws,
};
pub use verification::{
    verify_claims_against_jwks, verify_claims_against_jwks_with_allowed_algs,
    verify_claims_against_jwks_with_header, verify_signature_only_claims_against_jwks,
    verify_signature_only_claims_against_jwks_with_allowed_algs,
    verify_signature_only_claims_against_jwks_with_header,
};

#[cfg(feature = "pqc-openssl-unstable")]
#[derive(Debug, Deserialize)]
struct PrivateAkpJwk {
    kty: String,
    kid: Option<String>,
    alg: String,
    #[serde(rename = "pub")]
    pub_: String,
    #[serde(rename = "priv")]
    priv_: String,
}

/// A freshly generated OpenSSL ML-DSA signing key for explicit PQC operation.
#[cfg(feature = "pqc-openssl-unstable")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedMlDsaKey {
    pub private_jwk_json: String,
    pub public_jwk: PublicJwk,
}

#[cfg(feature = "pqc-openssl-unstable")]
fn openssl_private_key_from_seed(
    algorithm: MlDsaAlgorithm,
    seed: &[u8],
) -> Result<PKey<Private>, JoseError> {
    PKey::private_key_from_seed(None, algorithm.key_type(), None, seed).map_err(|e| {
        JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("AKP private JWK seed was rejected by OpenSSL: {e}"),
        )
    })
}

#[cfg(feature = "pqc-openssl-unstable")]
fn openssl_public_key_from_raw_bytes(
    algorithm: MlDsaAlgorithm,
    public_key: &[u8],
) -> Result<PKey<Public>, JoseError> {
    PKey::public_key_from_raw_bytes_ex(None, algorithm.key_type(), None, public_key).map_err(|e| {
        JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("AKP public JWK pub was rejected by OpenSSL: {e}"),
        )
    })
}

#[cfg(feature = "pqc-openssl-unstable")]
fn openssl_raw_public_key(key_pair: &PKey<Private>) -> Result<Vec<u8>, JoseError> {
    key_pair.raw_public_key().map_err(|e| {
        JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("derive ML-DSA public key from OpenSSL private key failed: {e}"),
        )
    })
}

#[cfg(feature = "pqc-openssl-unstable")]
fn openssl_sign_mldsa(
    algorithm: MlDsaAlgorithm,
    key_pair: &PKey<Private>,
    signing_input: &[u8],
) -> Result<Vec<u8>, JoseError> {
    let mut signer = OpenSslSigner::new_without_digest(key_pair).map_err(|e| {
        JoseError::new(JoseErrorKind::InvalidKey, format!("create ML-DSA signer failed: {e}"))
    })?;
    let signature = signer.sign_oneshot_to_vec(signing_input).map_err(|e| {
        JoseError::new(JoseErrorKind::InvalidKey, format!("ML-DSA signing failed: {e}"))
    })?;
    if signature.len() != algorithm.signature_len() {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            format!(
                "ML-DSA signature length was {} bytes, expected {} for {}",
                signature.len(),
                algorithm.signature_len(),
                algorithm.jose_alg()
            ),
        ));
    }
    Ok(signature)
}

#[cfg(feature = "pqc-openssl-unstable")]
pub struct MlDsaJoseSigner {
    kid: String,
    algorithm: MlDsaAlgorithm,
    key_pair: PKey<Private>,
    public_jwk: PublicJwk,
}

#[cfg(feature = "pqc-openssl-unstable")]
impl fmt::Debug for MlDsaJoseSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaJoseSigner")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm.jose_alg())
            .finish()
    }
}

#[cfg(feature = "pqc-openssl-unstable")]
impl MlDsaJoseSigner {
    /// Build an ML-DSA signer from an RFC 9964 private AKP JWK.
    ///
    /// RFC 9964 uses a 32-byte seed in the `priv` member; expanded private key
    /// encodings are intentionally not accepted here.
    pub fn from_private_jwk_for_backend(
        selection: &BackendSelection,
        private_jwk_json: impl AsRef<str>,
        fallback_kid: impl Into<String>,
    ) -> Result<Self, JoseError> {
        resolve_backend(selection)?;
        let selected_algorithm = selected_pqc_algorithm(selection)?;
        let jwk: PrivateAkpJwk = serde_json::from_str(private_jwk_json.as_ref()).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidKey, format!("invalid AKP private JWK JSON: {e}"))
        })?;
        if jwk.kty != "AKP" {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                format!("unsupported private JWK key type {}", jwk.kty),
            ));
        }
        let algorithm = MlDsaAlgorithm::from_jose_alg(&jwk.alg).ok_or_else(|| {
            JoseError::new(
                JoseErrorKind::UnsupportedAlgorithm,
                format!("unsupported AKP private JWK alg {}", jwk.alg),
            )
        })?;
        if algorithm != selected_algorithm {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "selected signing algorithm does not match AKP private JWK alg",
            ));
        }
        let seed = decode_jwk_octets("AKP private JWK priv", &jwk.priv_)?;
        if seed.len() != 32 {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "AKP private JWK priv must be a 32-byte seed",
            ));
        }
        let supplied_public = decode_jwk_octets("AKP private JWK pub", &jwk.pub_)?;
        if supplied_public.len() != algorithm.public_key_len() {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                format!(
                    "AKP private JWK pub length must be {} bytes for {}",
                    algorithm.public_key_len(),
                    algorithm.jose_alg()
                ),
            ));
        }
        let key_pair = openssl_private_key_from_seed(algorithm, &seed)?;
        let derived_public = openssl_raw_public_key(&key_pair)?;
        if derived_public.as_slice() != supplied_public.as_slice() {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "AKP private JWK pub does not match priv-derived public key",
            ));
        }
        let public = URL_SAFE_NO_PAD.encode(&derived_public);
        let fallback_kid = fallback_kid.into();
        let kid = jwk.kid.unwrap_or_else(|| {
            if fallback_kid.is_empty() {
                akp_jwk_thumbprint(algorithm.jose_alg(), &public)
            } else {
                fallback_kid
            }
        });
        let public_jwk = PublicJwk {
            kty: "AKP".to_string(),
            kid: kid.clone(),
            use_: "sig".to_string(),
            alg: algorithm.jose_alg().to_string(),
            n: None,
            e: None,
            pub_: Some(public),
        };
        Ok(Self { kid, algorithm, key_pair, public_jwk })
    }

    /// Generate a deterministic test signer from a 32-byte seed.
    pub fn from_seed_for_tests(
        algorithm: MlDsaAlgorithm,
        seed: [u8; 32],
        kid: impl Into<String>,
    ) -> Result<Self, JoseError> {
        let key_pair = openssl_private_key_from_seed(algorithm, &seed)?;
        let public = URL_SAFE_NO_PAD.encode(openssl_raw_public_key(&key_pair)?);
        let kid = kid.into();
        let public_jwk = PublicJwk {
            kty: "AKP".to_string(),
            kid: kid.clone(),
            use_: "sig".to_string(),
            alg: algorithm.jose_alg().to_string(),
            n: None,
            e: None,
            pub_: Some(public),
        };
        Ok(Self { kid, algorithm, key_pair, public_jwk })
    }

    /// Generate an RFC 9964 AKP private JWK backed by an OpenSSL ML-DSA seed.
    ///
    /// The returned JSON contains private `priv` seed material and must only be
    /// written to an explicitly requested secret file. Callers should publish
    /// `public_jwk` or `public_jwks()` for verification paths.
    pub fn generate_private_jwk(
        algorithm: MlDsaAlgorithm,
        kid: Option<&str>,
    ) -> Result<GeneratedMlDsaKey, JoseError> {
        let rng = SystemRandom::new();
        let mut seed = [0_u8; 32];
        rng.fill(&mut seed).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidKey, format!("ML-DSA seed generation failed: {e}"))
        })?;
        let key_pair = openssl_private_key_from_seed(algorithm, &seed)?;
        let public = URL_SAFE_NO_PAD.encode(openssl_raw_public_key(&key_pair)?);
        let kid = kid
            .filter(|value| !value.trim().is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| akp_jwk_thumbprint(algorithm.jose_alg(), &public));
        let private_jwk = serde_json::json!({
            "kty": "AKP",
            "kid": kid,
            "use": "sig",
            "alg": algorithm.jose_alg(),
            "pub": public,
            "priv": URL_SAFE_NO_PAD.encode(seed),
        });
        let private_jwk_json = serde_json::to_string_pretty(&private_jwk)
            .map(|mut value| {
                value.push('\n');
                value
            })
            .map_err(|e| {
                JoseError::new(
                    JoseErrorKind::InvalidKey,
                    format!("encode generated ML-DSA JWK failed: {e}"),
                )
            })?;
        let signer = Self::from_private_jwk_for_backend(
            &BackendSelection::parse(algorithm.jose_alg()),
            &private_jwk_json,
            "",
        )?;
        Ok(GeneratedMlDsaKey { private_jwk_json, public_jwk: signer.public_jwk() })
    }

    pub fn sign_json_claims<T: Serialize>(&self, claims: &T) -> Result<String, JoseError> {
        self.sign_json_claims_with_typ(claims, "JWT")
    }

    fn sign_json_claims_with_typ<T: Serialize>(
        &self,
        claims: &T,
        typ: &str,
    ) -> Result<String, JoseError> {
        #[derive(Serialize)]
        struct ProtectedHeader<'a> {
            alg: &'a str,
            kid: &'a str,
            typ: &'a str,
        }

        let header = ProtectedHeader { alg: self.algorithm.jose_alg(), kid: &self.kid, typ };
        let protected = serde_json::to_vec(&header).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidClaims, format!("encode JWS header failed: {e}"))
        })?;
        let payload = serde_json::to_vec(claims).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidClaims, format!("encode claims failed: {e}"))
        })?;
        let signing_input =
            format!("{}.{}", URL_SAFE_NO_PAD.encode(protected), URL_SAFE_NO_PAD.encode(payload));
        let signature =
            openssl_sign_mldsa(self.algorithm, &self.key_pair, signing_input.as_bytes())?;
        Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }

    fn public_jwk(&self) -> PublicJwk {
        self.public_jwk.clone()
    }
}

/// ML-DSA JOSE signer that delegates the private signing operation to a provider.
#[cfg(feature = "pqc-openssl-unstable")]
pub struct ExternalMlDsaJoseSigner {
    kid: String,
    algorithm: MlDsaAlgorithm,
    public_jwk: PublicJwk,
    provider: Arc<dyn ExternalMlDsaSignerProvider>,
}

#[cfg(feature = "pqc-openssl-unstable")]
impl fmt::Debug for ExternalMlDsaJoseSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalMlDsaJoseSigner")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm.jose_alg())
            .finish()
    }
}

#[cfg(feature = "pqc-openssl-unstable")]
impl ExternalMlDsaJoseSigner {
    pub fn new(
        kid: impl Into<String>,
        public_jwk: PublicJwk,
        provider: Arc<dyn ExternalMlDsaSignerProvider>,
    ) -> Result<Self, JoseError> {
        let kid = kid.into();
        if kid.trim().is_empty() {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "external ML-DSA signer kid is required",
            ));
        }
        validate_public_jwk(&public_jwk)?;
        let algorithm = provider.algorithm();
        if public_jwk.kty != "AKP" || public_jwk.alg != algorithm.jose_alg() {
            return Err(JoseError::new(
                JoseErrorKind::UnsupportedAlgorithm,
                "external ML-DSA signer public JWK must be AKP with matching ML-DSA alg",
            ));
        }
        if public_jwk.kid != kid {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "external ML-DSA signer kid does not match public JWK kid",
            ));
        }
        let public = akp_public_key_from_jwk(&public_jwk)?;
        if public.algorithm != algorithm {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "external ML-DSA signer provider alg does not match public JWK",
            ));
        }
        Ok(Self { kid, algorithm, public_jwk, provider })
    }

    fn sign_json_claims_with_typ<T: Serialize>(
        &self,
        claims: &T,
        typ: &str,
    ) -> Result<String, JoseError> {
        #[derive(Serialize)]
        struct ProtectedHeader<'a> {
            alg: &'a str,
            kid: &'a str,
            typ: &'a str,
        }

        let header = ProtectedHeader { alg: self.algorithm.jose_alg(), kid: &self.kid, typ };
        let protected = serde_json::to_vec(&header).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidClaims, format!("encode JWS header failed: {e}"))
        })?;
        let payload = serde_json::to_vec(claims).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidClaims, format!("encode claims failed: {e}"))
        })?;
        let signing_input =
            format!("{}.{}", URL_SAFE_NO_PAD.encode(protected), URL_SAFE_NO_PAD.encode(payload));
        let signature = self.provider.sign_mldsa(signing_input.as_bytes())?;
        if signature.len() != self.algorithm.signature_len() {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "external ML-DSA provider returned wrong-sized signature",
            ));
        }
        Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

/// Test/mock provider for exercising the external ML-DSA boundary.
#[cfg(feature = "pqc-openssl-unstable")]
pub struct MockExternalMlDsaProvider {
    algorithm: MlDsaAlgorithm,
    key_pair: PKey<Private>,
}

#[cfg(feature = "pqc-openssl-unstable")]
impl fmt::Debug for MockExternalMlDsaProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockExternalMlDsaProvider")
            .field("algorithm", &self.algorithm.jose_alg())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "pqc-openssl-unstable")]
impl MockExternalMlDsaProvider {
    pub fn from_private_jwk_for_backend(
        selection: &BackendSelection,
        private_jwk_json: impl AsRef<str>,
    ) -> Result<(Self, PublicJwk), JoseError> {
        resolve_backend(selection)?;
        let selected_algorithm = selected_pqc_algorithm(selection)?;
        let signer =
            MlDsaJoseSigner::from_private_jwk_for_backend(selection, private_jwk_json, "")?;
        if signer.algorithm != selected_algorithm {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "mock external ML-DSA provider alg mismatch",
            ));
        }
        let public_jwk = signer.public_jwk();
        Ok((Self { algorithm: signer.algorithm, key_pair: signer.key_pair }, public_jwk))
    }
}

#[cfg(feature = "pqc-openssl-unstable")]
impl ExternalMlDsaSignerProvider for MockExternalMlDsaProvider {
    fn algorithm(&self) -> MlDsaAlgorithm {
        self.algorithm
    }

    fn sign_mldsa(&self, signing_input: &[u8]) -> Result<Vec<u8>, JoseError> {
        openssl_sign_mldsa(self.algorithm, &self.key_pair, signing_input)
    }
}

#[cfg(feature = "pqc-openssl-unstable")]
impl JoseSigner for MlDsaJoseSigner {
    fn alg(&self) -> &'static str {
        self.algorithm.jose_alg()
    }

    fn sign_claims(&self, claims: &MintedClaims) -> Result<String, JoseError> {
        self.sign_json_claims_with_typ(claims, "at+jwt")
    }

    fn public_jwks(&self) -> JwksDocument {
        JwksDocument::new(vec![self.public_jwk()])
    }

    fn verify_claims(&self, token: &str) -> Result<MintedClaims, JoseError> {
        let header = decode_compact_jws_header(token)?;
        if header.alg != self.algorithm.jose_alg() {
            return Err(JoseError::new(
                JoseErrorKind::VerificationFailed,
                "unexpected JWS algorithm",
            ));
        }
        if header.kid.as_deref() != Some(self.kid.as_str()) {
            return Err(JoseError::new(JoseErrorKind::VerificationFailed, "unexpected JWS kid"));
        }
        verify_claims_against_jwks(token, &self.public_jwks())
    }
}

#[cfg(feature = "pqc-openssl-unstable")]
impl JoseSigner for ExternalMlDsaJoseSigner {
    fn alg(&self) -> &'static str {
        self.algorithm.jose_alg()
    }

    fn sign_claims(&self, claims: &MintedClaims) -> Result<String, JoseError> {
        self.sign_json_claims_with_typ(claims, "at+jwt")
    }

    fn public_jwks(&self) -> JwksDocument {
        JwksDocument::new(vec![self.public_jwk.clone()])
    }

    fn verify_claims(&self, token: &str) -> Result<MintedClaims, JoseError> {
        let header = decode_compact_jws_header(token)?;
        if header.alg != self.algorithm.jose_alg() {
            return Err(JoseError::new(
                JoseErrorKind::VerificationFailed,
                "unexpected JWS algorithm",
            ));
        }
        if header.kid.as_deref() != Some(self.kid.as_str()) {
            return Err(JoseError::new(JoseErrorKind::VerificationFailed, "unexpected JWS kid"));
        }
        verify_claims_against_jwks(token, &self.public_jwks())
    }
}

#[cfg(test)]
mod tests;
