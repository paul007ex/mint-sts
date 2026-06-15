#![forbid(unsafe_code)]

//! Core token-exchange policy and claim-shaping crate for `qumint-sts`.
//!
//! This crate owns the stable, protocol-facing semantics that the current Python
//! implementation already proves through contract tests.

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
