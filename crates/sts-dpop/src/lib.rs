#![forbid(unsafe_code)]

//! RFC 9449 DPoP proof validation for `qumint-sts`.
//!
//! DPoP proof verification is intentionally separate from trusted-token
//! verification: a proof is self-signed by the holder key embedded in the JOSE
//! header, then bound into the minted access token as `cnf.jkt`.

mod model;
mod validation;

pub use model::*;
pub use validation::{dpop_htu_for_request_uri, generate_dpop_jti, validate_dpop_proof};

#[cfg(test)]
mod tests;
