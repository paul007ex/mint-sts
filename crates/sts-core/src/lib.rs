#![forbid(unsafe_code)]

//! Core token-exchange policy and claim-shaping crate for `mint-sts`.
//!
//! This crate owns the stable, protocol-facing semantics that the current Python
//! implementation already proves through contract tests.

/// The only post-quantum signing algorithm for locally issued tokens.
pub const DEFAULT_STS_SIGNING_ALG: &str = "ML-DSA-87";

/// External verification has its own trust policy.
pub fn is_local_signing_alg(alg: &str) -> bool {
    matches!(alg, DEFAULT_STS_SIGNING_ALG | "RS256")
}

mod claims;
mod policy;
mod request;

pub use claims::MintedClaims;
pub use policy::{
    ACCESS_TOKEN_TYPE, ActClaim, CoreError, CoreErrorKind, JWT_TOKEN_TYPE,
    TOKEN_EXCHANGE_GRANT_TYPE, build_act, build_scoped_payload, downscope, resolve_target,
};
pub use request::ExchangeRequest;

#[cfg(test)]
mod tests;
