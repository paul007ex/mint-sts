#![forbid(unsafe_code)]

//! JOSE/JWK/JWKS, signing, and backend-selection crate for `mint-sts`.
//!
//! This crate owns the signing surface and fail-closed backend selection. The
//! default build is classical RS256-only. The explicit PQC feature adds RFC 9964
//! ML-DSA-87 issuance and verification of all three ML-DSA parameter sets.
//! A PQC selection never falls back to RS256.

mod backend;
mod external_rs256;
#[cfg(feature = "pqc-openssl-unstable")]
mod mldsa;
mod model;
mod public_key;
mod rsa_key;
mod rsa_signer;
mod verification;
pub(crate) use backend::ensure_classical_backend;
pub use backend::resolve_backend;
#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) use backend::selected_pqc_algorithm;
pub use external_rs256::ExternalRs256JoseSigner;
#[cfg(test)]
pub(crate) use external_rs256::FixtureExternalRs256Provider;
#[cfg(all(test, feature = "pqc-openssl-unstable"))]
pub(crate) use mldsa::FixtureExternalMlDsaProvider;
#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) use mldsa::openssl_public_key_from_raw_bytes;
#[cfg(feature = "pqc-openssl-unstable")]
pub use mldsa::{ExternalMlDsaJoseSigner, GeneratedMlDsaKey, MlDsaJoseSigner};
#[cfg(feature = "pqc-openssl-unstable")]
pub use model::ExternalMlDsaSignerProvider;
pub use model::{
    BackendSelection, DecodedAkpPublicKey, DecodedRsaPublicKey, ExternalRs256SignerProvider,
    JoseError, JoseErrorKind, JoseSigner, JwksDocument, MlDsaAlgorithm, PublicJwk, VerifiedJws,
    is_pqc_jws_alg, openssl_version_text, supported_jws_signing_algs,
};
#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) use public_key::akp_jwk_thumbprint;
#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) use public_key::decode_jwk_octets;
pub use public_key::{
    akp_public_key_from_jwk, rsa_public_key_bits_from_jwk, rsa_public_key_from_jwk,
    validate_public_jwk,
};
pub(crate) use public_key::{
    decode_compact_segment, decode_jwk_component, rsa_jwk_thumbprint, rsa_modulus_bits,
    validate_public_components,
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

pub use sts_core::DEFAULT_STS_SIGNING_ALG;

#[cfg(test)]
mod tests;
