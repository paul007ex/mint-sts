use std::fmt;
use std::sync::Arc;

#[cfg(test)]
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Serialize;
use sts_core::MintedClaims;

#[cfg(test)]
use crate::{
    BackendSelection, PrivateRsaJwk, ensure_classical_backend, rsa_private_jwk_to_pkcs1_der,
};
use crate::{
    ExternalRs256SignerProvider, JoseError, JoseErrorKind, JoseSigner, JwksDocument, PublicJwk,
    decode_compact_jws_header, validate_public_jwk, verify_claims_against_jwks,
};

/// RS256 JOSE signer that delegates the private signing operation to a provider.
pub struct ExternalRs256JoseSigner {
    kid: String,
    public_jwk: PublicJwk,
    provider: Arc<dyn ExternalRs256SignerProvider>,
}

impl fmt::Debug for ExternalRs256JoseSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalRs256JoseSigner")
            .field("kid", &self.kid)
            .field("alg", &"RS256")
            .finish()
    }
}

impl ExternalRs256JoseSigner {
    pub fn new(
        kid: impl Into<String>,
        public_jwk: PublicJwk,
        provider: Arc<dyn ExternalRs256SignerProvider>,
    ) -> Result<Self, JoseError> {
        let kid = kid.into();
        if kid.trim().is_empty() {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "external signer kid is required",
            ));
        }
        validate_public_jwk(&public_jwk)?;
        if public_jwk.kty != "RSA" || public_jwk.alg != "RS256" {
            return Err(JoseError::new(
                JoseErrorKind::UnsupportedAlgorithm,
                "external signer currently supports RS256 RSA public keys only",
            ));
        }
        if public_jwk.kid != kid {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "external signer kid does not match public JWK kid",
            ));
        }
        Ok(Self { kid, public_jwk, provider })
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

        let header = ProtectedHeader { alg: "RS256", kid: &self.kid, typ };
        let protected = serde_json::to_vec(&header).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidClaims, format!("encode JWS header failed: {e}"))
        })?;
        let payload = serde_json::to_vec(claims).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidClaims, format!("encode claims failed: {e}"))
        })?;
        let signing_input =
            format!("{}.{}", URL_SAFE_NO_PAD.encode(protected), URL_SAFE_NO_PAD.encode(payload));
        let signature = self.provider.sign_rs256(signing_input.as_bytes())?;
        Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

impl JoseSigner for ExternalRs256JoseSigner {
    fn alg(&self) -> &'static str {
        "RS256"
    }

    fn sign_claims(&self, claims: &MintedClaims) -> Result<String, JoseError> {
        self.sign_json_claims_with_typ(claims, "at+jwt")
    }

    fn public_jwks(&self) -> JwksDocument {
        JwksDocument::new(vec![self.public_jwk.clone()])
    }

    fn verify_claims(&self, token: &str) -> Result<MintedClaims, JoseError> {
        let header = decode_compact_jws_header(token)?;
        if header.alg != "RS256" {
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

/// Test/fixture provider for exercising the external signer boundary without cloud SDKs.
///
/// This is intentionally named and documented as a fixture provider. Production KMS/HSM
/// integrations should implement `ExternalRs256SignerProvider` without loading local
/// private key material.
#[cfg(test)]
pub struct FixtureExternalRs256Provider {
    key_pair: RsaKeyPair,
    signature_len: usize,
}

#[cfg(test)]
impl fmt::Debug for FixtureExternalRs256Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FixtureExternalRs256Provider").finish_non_exhaustive()
    }
}

#[cfg(test)]
impl FixtureExternalRs256Provider {
    pub fn from_private_jwk_for_backend(
        selection: &BackendSelection,
        private_jwk_json: impl AsRef<str>,
    ) -> Result<Self, JoseError> {
        ensure_classical_backend(selection)?;
        let jwk: PrivateRsaJwk = serde_json::from_str(private_jwk_json.as_ref()).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidKey, format!("invalid RSA private JWK JSON: {e}"))
        })?;
        if jwk.kty != "RSA" {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                format!("unsupported private JWK key type {}", jwk.kty),
            ));
        }
        let private_der = rsa_private_jwk_to_pkcs1_der(&jwk)?;
        let key_pair = RsaKeyPair::from_der(&private_der).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidKey, format!("invalid RSA private key: {e}"))
        })?;
        if key_pair.public_modulus_len() * 8 < 2048 {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "RSA signing key modulus must be at least 2048 bits",
            ));
        }
        let signature_len = key_pair.public_modulus_len();
        Ok(Self { key_pair, signature_len })
    }
}

#[cfg(test)]
impl ExternalRs256SignerProvider for FixtureExternalRs256Provider {
    fn sign_rs256(&self, signing_input: &[u8]) -> Result<Vec<u8>, JoseError> {
        let rng = SystemRandom::new();
        let mut signature = vec![0_u8; self.signature_len];
        self.key_pair.sign(&RSA_PKCS1_SHA256, &rng, signing_input, &mut signature).map_err(
            |e| {
                JoseError::new(
                    JoseErrorKind::InvalidKey,
                    format!("external RS256 signing failed: {e}"),
                )
            },
        )?;
        Ok(signature)
    }
}
