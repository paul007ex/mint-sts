use std::fmt;

/// Failure categories for replay enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayErrorKind {
    InvalidRequest,
    ReplayDetected,
    StoreFull,
}

impl fmt::Display for ReplayErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self {
            Self::InvalidRequest => "invalid_request",
            Self::ReplayDetected => "invalid_request",
            Self::StoreFull => "service_unavailable",
        };
        f.write_str(code)
    }
}

/// A stable replay-layer error for token exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayError {
    pub kind: ReplayErrorKind,
    pub message: String,
}

impl ReplayError {
    pub fn new(kind: ReplayErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for ReplayError {}

/// Replay-store behavior for single-use sender-constraining tokens.
pub trait ReplayStore: Send + Sync {
    fn check_and_record(&self, jti: &str, exp: i64, now: i64) -> Result<(), ReplayError>;

    fn health_check(&self) -> Result<(), ReplayError> {
        Ok(())
    }

    fn cache_size(&self) -> usize {
        0
    }
}

/// The active replay-store boundary for the current process.
pub struct ReplayPolicy {
    store: Box<dyn ReplayStore>,
}

impl ReplayPolicy {
    pub fn new(store: impl ReplayStore + 'static) -> Self {
        Self { store: Box::new(store) }
    }

    pub fn in_memory() -> Self {
        Self::new(crate::replay::InMemoryReplayStore::default())
    }

    pub fn check_and_record(&self, jti: &str, exp: i64, now: i64) -> Result<(), ReplayError> {
        self.store.check_and_record(jti, exp, now)
    }

    pub fn health_check(&self) -> Result<(), ReplayError> {
        self.store.health_check()
    }

    pub fn cache_size(&self) -> usize {
        self.store.cache_size()
    }
}

/// Shared revocation deny-list behavior for issued tokens.
pub trait RevocationStore: Send + Sync {
    /// Mark `key` revoked until `exp`. Idempotent. `max_seen` bounds the store.
    fn revoke(&self, key: &str, exp: i64, now: i64, max_seen: usize) -> Result<(), ReplayError>;

    /// Whether `key` is currently revoked. Returns `Err` if the backend is
    /// unavailable so the caller can fail closed (treat as revoked).
    fn is_revoked(&self, key: &str, now: i64) -> Result<bool, ReplayError>;

    fn health_check(&self) -> Result<(), ReplayError> {
        Ok(())
    }

    fn cache_size(&self) -> usize {
        0
    }
}

/// The active revocation boundary for the current process (#62).
pub struct RevocationPolicy {
    store: Box<dyn RevocationStore>,
}

impl RevocationPolicy {
    pub fn new(store: impl RevocationStore + 'static) -> Self {
        Self { store: Box::new(store) }
    }

    pub fn in_memory() -> Self {
        Self::new(crate::revocation::InMemoryRevocationStore::new())
    }

    pub fn revoke(
        &self,
        key: &str,
        exp: i64,
        now: i64,
        max_seen: usize,
    ) -> Result<(), ReplayError> {
        self.store.revoke(key, exp, now, max_seen)
    }

    /// Fail-closed query: on backend error, treat the token as revoked.
    pub fn is_revoked_or_unavailable(&self, key: &str, now: i64) -> bool {
        self.store.is_revoked(key, now).unwrap_or(true)
    }

    pub fn health_check(&self) -> Result<(), ReplayError> {
        self.store.health_check()
    }

    pub fn cache_size(&self) -> usize {
        self.store.cache_size()
    }
}
