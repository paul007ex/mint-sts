#![forbid(unsafe_code)]

//! Replay-state crate for `qumint-sts`.
//!
//! This crate owns jti replay state, sender-constraining replay keys, and the
//! fail-closed replay policy.

mod model;
mod replay;
mod revocation;

pub use model::{
    ReplayError, ReplayErrorKind, ReplayPolicy, ReplayStore, RevocationPolicy, RevocationStore,
};
pub use replay::{FileReplayStore, InMemoryReplayStore, dpop_replay_key};
pub use revocation::{FileRevocationStore, InMemoryRevocationStore};

#[cfg(test)]
mod tests;
