use aws_lc_rs::{
    encoding::{AsDer, Pkcs8V1Der},
    signature::{KeyPair as AwsKeyPair, RsaKeyPair, RsaPublicKeyComponents},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::Serialize;
use sts_core::MintedClaims;

use crate::{
    BackendSelection, JoseError, JoseErrorKind, JoseSigner, JwksDocument, PrivateRsaJwk, PublicJwk,
    decode_compact_jws_header, decode_jwk_component, ensure_classical_backend,
    map_jwt_encode_error, map_jwt_key_error, normalize_rsa_private_key_der, parse_compact_jws,
    private_jwk_json_from_pkcs8_der, rsa_jwk_thumbprint, rsa_modulus_bits,
    rsa_private_jwk_to_pkcs1_der, validate_public_components, verify_claims_against_jwks,
};

/// Classical RS256 backend.
#[derive(Debug, Clone)]
pub struct RsaJoseSigner {
    kid: String,
    encoding_key: EncodingKey,
    public_jwk: PublicJwk,
}

/// A freshly generated classical RSA signing key for file-backed operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedRsaKey {
    pub private_jwk_json: String,
    pub public_jwk: PublicJwk,
}

impl RsaJoseSigner {
    /// Build the RS256 signer only when backend policy selected the classical path.
    ///
    /// This keeps fail-closed backend selection at the key-loading boundary: a
    /// requested PQC backend must not accidentally instantiate the classical
    /// signer and continue as RS256.
    pub fn from_pkcs1_pem_for_backend(
        selection: &BackendSelection,
        private_pem: impl AsRef<str>,
        kid: impl Into<String>,
    ) -> Result<Self, JoseError> {
        ensure_classical_backend(selection)?;
        Self::from_pkcs1_pem(private_pem, kid)
    }

    /// Build the RS256 signer from a private RSA JWK only when the selected
    /// backend is classical.
    pub fn from_private_jwk_for_backend(
        selection: &BackendSelection,
        private_jwk_json: impl AsRef<str>,
        fallback_kid: impl Into<String>,
    ) -> Result<Self, JoseError> {
        ensure_classical_backend(selection)?;
        Self::from_private_jwk(private_jwk_json, fallback_kid)
    }

    /// Build the RS256 signer from a private RSA JWK.
    pub fn from_private_jwk(
        private_jwk_json: impl AsRef<str>,
        fallback_kid: impl Into<String>,
    ) -> Result<Self, JoseError> {
        let jwk: PrivateRsaJwk = serde_json::from_str(private_jwk_json.as_ref()).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidKey, format!("invalid RSA private JWK JSON: {e}"))
        })?;
        if jwk.kty != "RSA" {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                format!("unsupported private JWK key type {}", jwk.kty),
            ));
        }
        let n = decode_jwk_component("n", &jwk.n)?;
        let e = decode_jwk_component("e", &jwk.e)?;
        validate_public_components(&n, &e)?;
        if rsa_modulus_bits(&n) < 2048 {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "RSA signing key modulus must be at least 2048 bits",
            ));
        }
        let private_der = rsa_private_jwk_to_pkcs1_der(&jwk)?;
        let kid = jwk.kid.unwrap_or_else(|| fallback_kid.into());
        Self::from_pkcs1_der(private_der, kid)
    }

    pub fn from_pkcs1_pem(
        private_pem: impl AsRef<str>,
        kid: impl Into<String>,
    ) -> Result<Self, JoseError> {
        let encoding_key = EncodingKey::from_rsa_pem(private_pem.as_ref().trim().as_bytes())
            .map_err(map_jwt_key_error)?;
        Self::from_pkcs1_der(encoding_key.inner(), kid)
    }

    /// Build the RS256 signer from a DER-encoded RSA private key only when the
    /// selected backend is classical. PKCS#1 and PKCS#8 DER are both accepted.
    pub fn from_private_key_der_for_backend(
        selection: &BackendSelection,
        private_der: impl AsRef<[u8]>,
        kid: impl Into<String>,
    ) -> Result<Self, JoseError> {
        ensure_classical_backend(selection)?;
        Self::from_private_key_der(private_der, kid)
    }

    /// Build the RS256 signer from a DER-encoded RSA private key.
    ///
    /// This accepts PKCS#1 `RSAPrivateKey` DER directly and PKCS#8
    /// `PrivateKeyInfo` DER by extracting the embedded PKCS#1 key.
    pub fn from_private_key_der(
        private_der: impl AsRef<[u8]>,
        kid: impl Into<String>,
    ) -> Result<Self, JoseError> {
        let private_der = normalize_rsa_private_key_der(private_der.as_ref())?;
        Self::from_pkcs1_der(private_der, kid)
    }

    fn from_pkcs1_der(
        private_der: impl AsRef<[u8]>,
        kid: impl Into<String>,
    ) -> Result<Self, JoseError> {
        let private_der = private_der.as_ref();
        let key_pair = RsaKeyPair::from_der(private_der).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidKey, format!("invalid RSA private key: {e}"))
        })?;
        if key_pair.public_modulus_len() * 8 < 2048 {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "RSA signing key modulus must be at least 2048 bits",
            ));
        }
        let public = key_pair.public_key();
        let components = RsaPublicKeyComponents::<Vec<u8>>::from(public);
        let kid = kid.into();
        let public_jwk = PublicJwk {
            kty: "RSA".to_string(),
            kid: kid.clone(),
            use_: "sig".to_string(),
            alg: "RS256".to_string(),
            n: Some(URL_SAFE_NO_PAD.encode(&components.n)),
            e: Some(URL_SAFE_NO_PAD.encode(&components.e)),
            pub_: None,
        };
        Ok(Self { kid, encoding_key: EncodingKey::from_rsa_der(private_der), public_jwk })
    }

    /// Generate an ephemeral 2048-bit RSA signer for tests and local fixtures.
    pub fn generate_for_tests(kid: impl Into<String>) -> Result<Self, JoseError> {
        let key_pair = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidKey, format!("generate RSA key failed: {e}"))
        })?;
        let private_der = AsDer::<Pkcs8V1Der>::as_der(&key_pair).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidKey, format!("encode RSA key failed: {e}"))
        })?;
        Self::from_private_key_der(private_der.as_ref(), kid)
    }

    /// Generate a 2048-bit RSA private JWK plus its public JWK.
    ///
    /// The public `kid` is the RFC 7638-style SHA-256 thumbprint of the RSA public
    /// JWK members so rotations get a deterministic key id for the generated key.
    pub fn generate_private_jwk() -> Result<GeneratedRsaKey, JoseError> {
        let key_pair = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidKey, format!("generate RSA key failed: {e}"))
        })?;
        let private_der = AsDer::<Pkcs8V1Der>::as_der(&key_pair).map_err(|e| {
            JoseError::new(JoseErrorKind::InvalidKey, format!("encode RSA key failed: {e}"))
        })?;
        let public = key_pair.public_key();
        let components = RsaPublicKeyComponents::<Vec<u8>>::from(public);
        let n = URL_SAFE_NO_PAD.encode(&components.n);
        let e = URL_SAFE_NO_PAD.encode(&components.e);
        let kid = rsa_jwk_thumbprint(&n, &e);
        let public_jwk = PublicJwk {
            kty: "RSA".to_string(),
            kid,
            use_: "sig".to_string(),
            alg: "RS256".to_string(),
            n: Some(n),
            e: Some(e),
            pub_: None,
        };
        let private_jwk_json = private_jwk_json_from_pkcs8_der(private_der.as_ref(), &public_jwk)?;

        Ok(GeneratedRsaKey { private_jwk_json, public_jwk })
    }

    fn public_jwk(&self) -> PublicJwk {
        self.public_jwk.clone()
    }

    /// Sign an arbitrary JSON payload as a compact JWS.
    ///
    /// This keeps compact-JWS construction in the JOSE layer while allowing
    /// verifier tests and adjacent JWT-shaped payloads to reuse the same RSA
    /// signing boundary.
    pub fn sign_json_claims<T: Serialize>(&self, claims: &T) -> Result<String, JoseError> {
        self.sign_json_claims_with_typ(claims, "JWT")
    }

    fn sign_json_claims_with_typ<T: Serialize>(
        &self,
        claims: &T,
        typ: &str,
    ) -> Result<String, JoseError> {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.kid.clone());
        header.typ = Some(typ.to_string());
        encode(&header, claims, &self.encoding_key).map_err(map_jwt_encode_error)
    }
}

impl JoseSigner for RsaJoseSigner {
    fn alg(&self) -> &'static str {
        "RS256"
    }

    fn sign_claims(&self, claims: &MintedClaims) -> Result<String, JoseError> {
        self.sign_json_claims_with_typ(claims, "at+jwt")
    }

    fn public_jwks(&self) -> JwksDocument {
        JwksDocument::new(vec![self.public_jwk()])
    }

    fn verify_claims(&self, token: &str) -> Result<MintedClaims, JoseError> {
        parse_compact_jws(token)?;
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
