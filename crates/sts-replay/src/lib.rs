#![forbid(unsafe_code)]

//! Replay-state crate for `qumint-sts`.
//!
//! This crate owns jti replay state, sender-constraining replay keys, and the
//! fail-closed replay policy.

mod model;
#[cfg(feature = "redis-state")]
mod redis_store;
mod replay;
mod revocation;

pub use model::{
    ReplayError, ReplayErrorKind, ReplayFuture, ReplayPolicy, ReplayStore, RevocationPolicy,
    RevocationStore,
};
#[cfg(feature = "redis-state")]
pub use redis_store::{RedisReplayStore, RedisRevocationStore, RedisStateConfig, RedisTlsMaterial};
pub use replay::{FileReplayStore, InMemoryReplayStore, dpop_replay_key};
pub use revocation::{FileRevocationStore, InMemoryRevocationStore};

#[cfg(test)]
mod tests;
