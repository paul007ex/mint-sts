use aws_lc_rs::digest::{SHA256, digest as aws_digest};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::{
    DecodedAkpPublicKey, DecodedRsaPublicKey, JoseError, JoseErrorKind, MlDsaAlgorithm, PublicJwk,
};

/// Parse a public RSA key from an RSA JWK.
///
/// This keeps key material handling in the JOSE crate instead of making the HTTP
/// or verification layers decode `n`/`e` on their own.
pub fn rsa_public_key_from_jwk(jwk: &PublicJwk) -> Result<DecodedRsaPublicKey, JoseError> {
    if jwk.kty != "RSA" {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("unsupported JWK key type {}", jwk.kty),
        ));
    }
    if jwk.alg != "RS256" {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("RSA JWK alg must be RS256, got {}", jwk.alg),
        ));
    }
    let n = decode_jwk_component(
        "n",
        jwk.n
            .as_deref()
            .ok_or_else(|| JoseError::new(JoseErrorKind::InvalidKey, "RSA public JWK missing n"))?,
    )?;
    let e = decode_jwk_component(
        "e",
        jwk.e
            .as_deref()
            .ok_or_else(|| JoseError::new(JoseErrorKind::InvalidKey, "RSA public JWK missing e"))?,
    )?;
    validate_public_components(&n, &e)?;
    Ok(DecodedRsaPublicKey { n, e })
}

/// Return the RSA modulus size for public-key policy checks.
pub fn rsa_public_key_bits_from_jwk(jwk: &PublicJwk) -> Result<usize, JoseError> {
    let public_key = rsa_public_key_from_jwk(jwk)?;
    Ok(rsa_modulus_bits(&public_key.n))
}

/// Parse a public AKP key from an RFC 9964 JWK.
pub fn akp_public_key_from_jwk(jwk: &PublicJwk) -> Result<DecodedAkpPublicKey, JoseError> {
    if jwk.kty != "AKP" {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("unsupported JWK key type {}", jwk.kty),
        ));
    }
    let algorithm = MlDsaAlgorithm::from_jose_alg(&jwk.alg).ok_or_else(|| {
        JoseError::new(JoseErrorKind::InvalidKey, format!("unsupported AKP alg {}", jwk.alg))
    })?;
    if jwk.n.is_some() || jwk.e.is_some() {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            "AKP public JWK must not contain RSA n/e members",
        ));
    }
    let public_key = decode_jwk_octets(
        "AKP public JWK pub",
        jwk.pub_.as_deref().ok_or_else(|| {
            JoseError::new(JoseErrorKind::InvalidKey, "AKP public JWK missing pub")
        })?,
    )?;
    if public_key.len() != algorithm.public_key_len() {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            format!(
                "AKP public JWK pub length must be {} bytes for {}",
                algorithm.public_key_len(),
                algorithm.jose_alg()
            ),
        ));
    }
    Ok(DecodedAkpPublicKey { algorithm, public_key })
}

/// Validate a public JWK without exposing or decoding private material.
pub fn validate_public_jwk(jwk: &PublicJwk) -> Result<(), JoseError> {
    if jwk.use_ != "sig" {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            "public JWK use must be sig for token signing verification",
        ));
    }
    match jwk.kty.as_str() {
        "RSA" => rsa_public_key_from_jwk(jwk).map(|_| ()),
        "AKP" => akp_public_key_from_jwk(jwk).map(|_| ()),
        other => Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("unsupported JWK key type {other}"),
        )),
    }
}

pub(crate) fn decode_jwk_component(name: &str, value: &str) -> Result<Vec<u8>, JoseError> {
    let bytes = decode_jwk_octets(&format!("RSA JWK {name}"), value)?;
    if bytes.is_empty() {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("invalid RSA JWK {name}: empty unsigned integer"),
        ));
    }
    Ok(bytes)
}

pub(crate) fn decode_jwk_octets(label: &str, value: &str) -> Result<Vec<u8>, JoseError> {
    URL_SAFE_NO_PAD.decode(value.as_bytes()).map_err(|e| {
        JoseError::new(JoseErrorKind::InvalidKey, format!("invalid {label} encoding: {e}"))
    })
}

pub(crate) fn decode_compact_segment(label: &str, value: &str) -> Result<Vec<u8>, JoseError> {
    URL_SAFE_NO_PAD.decode(value.as_bytes()).map_err(|e| {
        JoseError::new(
            JoseErrorKind::InvalidCompactJws,
            format!("invalid compact {label} encoding: {e}"),
        )
    })
}

pub(crate) fn validate_public_components(n: &[u8], e: &[u8]) -> Result<(), JoseError> {
    if n.is_empty() || e.is_empty() {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            "RSA public key components must be non-empty",
        ));
    }
    if n[0] == 0 || e[0] == 0 {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            "RSA public key components must use minimal unsigned encoding",
        ));
    }
    Ok(())
}

pub(crate) fn rsa_modulus_bits(n: &[u8]) -> usize {
    let Some(first_nonzero) = n.iter().position(|byte| *byte != 0) else {
        return 0;
    };
    let bytes = &n[first_nonzero..];
    (bytes.len() - 1) * 8 + (8 - bytes[0].leading_zeros() as usize)
}

pub(crate) fn rsa_jwk_thumbprint(n: &str, e: &str) -> String {
    let canonical = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
    URL_SAFE_NO_PAD.encode(aws_digest(&SHA256, canonical.as_bytes()).as_ref())
}

#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) fn akp_jwk_thumbprint(alg: &str, public: &str) -> String {
    let canonical = format!(r#"{{"alg":"{alg}","kty":"AKP","pub":"{public}"}}"#);
    URL_SAFE_NO_PAD.encode(aws_digest(&SHA256, canonical.as_bytes()).as_ref())
}
