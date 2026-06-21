use jsonwebtoken::{
    Validation, decode,
    errors::{Error as JwtError, ErrorKind as JwtErrorKind},
};
use serde::{Deserialize, de::DeserializeOwned};

#[cfg(feature = "pqc-openssl-unstable")]
use super::akp_public_key_from_jwk;
use super::{
    JoseError, JoseErrorKind, JwksDocument, MlDsaAlgorithm, PublicJwk, VerifiedJws,
    decode_compact_segment, rsa_public_key_from_jwk,
};

#[derive(Debug, Deserialize)]
pub(crate) struct CompactJwsHeader {
    pub(crate) alg: String,
    pub(crate) kid: Option<String>,
    pub(crate) typ: Option<String>,
}

pub(crate) fn parse_compact_jws(token: &str) -> Result<(&str, &str, &str), JoseError> {
    let mut parts = token.split('.');
    let header = parts.next().ok_or_else(|| {
        JoseError::new(JoseErrorKind::InvalidCompactJws, "compact JWS must have three parts")
    })?;
    let payload = parts.next().ok_or_else(|| {
        JoseError::new(JoseErrorKind::InvalidCompactJws, "compact JWS must have three parts")
    })?;
    let signature = parts.next().ok_or_else(|| {
        JoseError::new(JoseErrorKind::InvalidCompactJws, "compact JWS must have three parts")
    })?;
    if parts.next().is_some() {
        return Err(JoseError::new(
            JoseErrorKind::InvalidCompactJws,
            "compact JWS must have exactly three parts",
        ));
    }
    Ok((header, payload, signature))
}

/// Verify a compact JWS against a JWKS and deserialize the payload.
///
/// NOTE: this performs only JOSE signature verification. Callers are still
/// responsible for validating token lifetime, issuer, audience, and any domain-
/// specific claim rules after claims decoding.
pub fn verify_claims_against_jwks<T: DeserializeOwned>(
    token: &str,
    jwks: &JwksDocument,
) -> Result<T, JoseError> {
    verify_signature_only_claims_against_jwks::<T>(token, jwks)
}

/// Verify a compact JWS against a JWKS and return claims plus selected header data.
///
/// NOTE: this performs only JOSE signature verification. Callers are still
/// responsible for validating token lifetime, issuer, audience, and any domain-
/// specific claim rules after claims decoding.
pub fn verify_claims_against_jwks_with_header<T: DeserializeOwned>(
    token: &str,
    jwks: &JwksDocument,
) -> Result<VerifiedJws<T>, JoseError> {
    verify_signature_only_claims_against_jwks_with_header(token, jwks)
}

/// Verify a compact JWS against a JWKS with an explicit algorithm allowlist.
///
/// NOTE: this performs only JOSE signature verification. Callers are still
/// responsible for validating token lifetime, issuer, audience, and any domain-
/// specific claim rules after claims decoding.
pub fn verify_claims_against_jwks_with_allowed_algs<T: DeserializeOwned>(
    token: &str,
    jwks: &JwksDocument,
    allowed_algs: &[&str],
) -> Result<VerifiedJws<T>, JoseError> {
    verify_signature_only_claims_against_jwks_with_allowed_algs(token, jwks, allowed_algs)
}

/// Verify a compact JWS against a JWKS and deserialize the payload using signature-only validation.
pub fn verify_signature_only_claims_against_jwks<T: DeserializeOwned>(
    token: &str,
    jwks: &JwksDocument,
) -> Result<T, JoseError> {
    verify_signature_only_claims_against_jwks_with_header(token, jwks)
        .map(|verified| verified.claims)
}

/// Verify a compact JWS against a JWKS and return claims plus selected header data
/// with signature-only checks.
pub fn verify_signature_only_claims_against_jwks_with_header<T: DeserializeOwned>(
    token: &str,
    jwks: &JwksDocument,
) -> Result<VerifiedJws<T>, JoseError> {
    verify_claims_against_jwks_inner(token, jwks, None)
}

/// Verify a compact JWS against a JWKS with an explicit algorithm allowlist and
/// signature-only checks.
pub fn verify_signature_only_claims_against_jwks_with_allowed_algs<T: DeserializeOwned>(
    token: &str,
    jwks: &JwksDocument,
    allowed_algs: &[&str],
) -> Result<VerifiedJws<T>, JoseError> {
    verify_claims_against_jwks_inner(token, jwks, Some(allowed_algs))
}

fn verify_claims_against_jwks_inner<T: DeserializeOwned>(
    token: &str,
    jwks: &JwksDocument,
    allowed_algs: Option<&[&str]>,
) -> Result<VerifiedJws<T>, JoseError> {
    let header = decode_compact_jws_header(token)?;
    if let Some(allowed_algs) = allowed_algs
        && !allowed_algs.iter().any(|allowed| *allowed == header.alg)
    {
        return Err(JoseError::new(
            JoseErrorKind::UnsupportedAlgorithm,
            format!("JWS algorithm {} is not allowed for this verification context", header.alg),
        ));
    }
    let kid = header.kid.as_deref().ok_or_else(|| {
        JoseError::new(JoseErrorKind::InvalidCompactJws, "compact JWS header missing kid")
    })?;
    let jwk = unique_jwk_for_kid(jwks, kid)?;
    let claims = match header.alg.as_str() {
        "RS256" => verify_rs256_claims_against_jwk(token, jwk)?,
        alg if MlDsaAlgorithm::from_jose_alg(alg).is_some() => {
            verify_mldsa_claims_against_jwk(token, jwk, alg)?
        }
        _ => {
            return Err(JoseError::new(
                JoseErrorKind::UnsupportedAlgorithm,
                format!("unsupported JWS algorithm {}", header.alg),
            ));
        }
    };

    Ok(VerifiedJws { claims, alg: header.alg, kid: kid.to_string(), typ: header.typ })
}

fn unique_jwk_for_kid<'a>(jwks: &'a JwksDocument, kid: &str) -> Result<&'a PublicJwk, JoseError> {
    let mut matches = jwks.keys.iter().filter(|key| key.kid == kid);
    let jwk = matches.next().ok_or_else(|| {
        JoseError::new(JoseErrorKind::VerificationFailed, format!("no JWK found for kid {kid}"))
    })?;
    if matches.next().is_some() {
        return Err(JoseError::new(
            JoseErrorKind::VerificationFailed,
            format!("multiple JWKs found for kid {kid}"),
        ));
    }
    Ok(jwk)
}

fn verify_rs256_claims_against_jwk<T: DeserializeOwned>(
    token: &str,
    jwk: &PublicJwk,
) -> Result<T, JoseError> {
    let _ = rsa_public_key_from_jwk(jwk)?;
    let n = jwk
        .n
        .as_deref()
        .ok_or_else(|| JoseError::new(JoseErrorKind::InvalidKey, "RSA public JWK missing n"))?;
    let e = jwk
        .e
        .as_deref()
        .ok_or_else(|| JoseError::new(JoseErrorKind::InvalidKey, "RSA public JWK missing e"))?;
    let decoding_key = jsonwebtoken::DecodingKey::from_rsa_components(n, e).map_err(|e| {
        JoseError::new(JoseErrorKind::InvalidKey, format!("invalid RSA public JWK: {e}"))
    })?;
    decode::<T>(token, &decoding_key, &signature_only_rs256_validation())
        .map(|decoded| decoded.claims)
        .map_err(map_jwt_decode_error)
}

#[cfg(feature = "pqc-openssl-unstable")]
fn verify_mldsa_claims_against_jwk<T: DeserializeOwned>(
    token: &str,
    jwk: &PublicJwk,
    header_alg: &str,
) -> Result<T, JoseError> {
    let header_algorithm = MlDsaAlgorithm::from_jose_alg(header_alg).ok_or_else(|| {
        JoseError::new(JoseErrorKind::UnsupportedAlgorithm, "unsupported ML-DSA algorithm")
    })?;
    let decoded_public = akp_public_key_from_jwk(jwk)?;
    if decoded_public.algorithm != header_algorithm {
        return Err(JoseError::new(
            JoseErrorKind::VerificationFailed,
            "JWS alg does not match AKP public key alg",
        ));
    }
    let (header_segment, payload_segment, signature_segment) = parse_compact_jws(token)?;
    let signature = decode_compact_segment("JWS signature", signature_segment)?;
    if signature.len() != header_algorithm.signature_len() {
        return Err(JoseError::new(
            JoseErrorKind::VerificationFailed,
            format!(
                "JWS signature length must be {} bytes for {}",
                header_algorithm.signature_len(),
                header_algorithm.jose_alg()
            ),
        ));
    }
    let signing_input = format!("{header_segment}.{payload_segment}");
    let public_key =
        super::openssl_public_key_from_raw_bytes(header_algorithm, &decoded_public.public_key)?;
    let mut verifier = openssl::sign::Verifier::new_without_digest(&public_key).map_err(|e| {
        JoseError::new(JoseErrorKind::InvalidKey, format!("create ML-DSA verifier failed: {e}"))
    })?;
    let valid = verifier.verify_oneshot(&signature, signing_input.as_bytes()).map_err(|e| {
        JoseError::new(
            JoseErrorKind::VerificationFailed,
            format!("ML-DSA verification failed: {e}"),
        )
    })?;
    if !valid {
        return Err(JoseError::new(JoseErrorKind::VerificationFailed, "JWS verification failed"));
    }
    decode_payload_claims(payload_segment)
}

#[cfg(not(feature = "pqc-openssl-unstable"))]
fn verify_mldsa_claims_against_jwk<T: DeserializeOwned>(
    _token: &str,
    _jwk: &PublicJwk,
    header_alg: &str,
) -> Result<T, JoseError> {
    Err(JoseError::new(
        JoseErrorKind::UnsupportedAlgorithm,
        format!("JWS algorithm {header_alg} requires the pqc-openssl-unstable feature"),
    ))
}

pub(crate) fn decode_compact_jws_header(token: &str) -> Result<CompactJwsHeader, JoseError> {
    let (header, _, _) = parse_compact_jws(token)?;
    let bytes = decode_compact_segment("JWS header", header)?;
    serde_json::from_slice(&bytes).map_err(|e| {
        JoseError::new(JoseErrorKind::InvalidCompactJws, format!("invalid compact JWS header: {e}"))
    })
}

#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) fn decode_payload_claims<T: DeserializeOwned>(
    payload_segment: &str,
) -> Result<T, JoseError> {
    let payload = super::decode_compact_segment("JWS payload", payload_segment)?;
    serde_json::from_slice(&payload).map_err(|e| {
        JoseError::new(JoseErrorKind::InvalidClaims, format!("invalid token claims: {e}"))
    })
}

pub(crate) fn signature_only_rs256_validation() -> Validation {
    let mut validation = Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.validate_exp = false;
    validation.validate_aud = false;
    validation.required_spec_claims.clear();
    validation
}

pub(crate) fn map_jwt_key_error(err: JwtError) -> JoseError {
    JoseError::new(JoseErrorKind::InvalidKey, format!("invalid JOSE key material: {err}"))
}

pub(crate) fn map_jwt_encode_error(err: JwtError) -> JoseError {
    let kind = match err.kind() {
        JwtErrorKind::Json(_) => JoseErrorKind::InvalidClaims,
        JwtErrorKind::InvalidKeyFormat
        | JwtErrorKind::InvalidRsaKey(_)
        | JwtErrorKind::RsaFailedSigning
        | JwtErrorKind::Signing(_) => JoseErrorKind::InvalidKey,
        _ => JoseErrorKind::VerificationFailed,
    };
    let message = match kind {
        JoseErrorKind::InvalidClaims => format!("encode claims failed: {err}"),
        JoseErrorKind::InvalidKey => format!("RSA signing failed: {err}"),
        _ => format!("JWT signing failed: {err}"),
    };
    JoseError::new(kind, message)
}

pub(crate) fn map_jwt_decode_error(err: JwtError) -> JoseError {
    let kind = match err.kind() {
        JwtErrorKind::InvalidToken | JwtErrorKind::Base64(_) | JwtErrorKind::Utf8(_) => {
            JoseErrorKind::InvalidCompactJws
        }
        JwtErrorKind::Json(_)
        | JwtErrorKind::MissingRequiredClaim(_)
        | JwtErrorKind::InvalidClaimFormat(_)
        | JwtErrorKind::ExpiredSignature
        | JwtErrorKind::InvalidIssuer
        | JwtErrorKind::InvalidAudience
        | JwtErrorKind::InvalidSubject
        | JwtErrorKind::ImmatureSignature => JoseErrorKind::InvalidClaims,
        JwtErrorKind::InvalidSignature
        | JwtErrorKind::InvalidAlgorithm
        | JwtErrorKind::MissingAlgorithm
        | JwtErrorKind::InvalidKeyFormat
        | JwtErrorKind::InvalidRsaKey(_) => JoseErrorKind::VerificationFailed,
        _ => JoseErrorKind::VerificationFailed,
    };
    let message = match kind {
        JoseErrorKind::InvalidCompactJws => format!("invalid compact JWS: {err}"),
        JoseErrorKind::InvalidClaims => format!("invalid token claims: {err}"),
        _ => format!("JWT verification failed: {err}"),
    };
    JoseError::new(kind, message)
}
