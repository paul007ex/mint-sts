#![forbid(unsafe_code)]

//! Replay-state crate for `qumint-sts`.
//!
//! This crate owns jti replay state, sender-constraining replay keys, and the
//! fail-closed replay policy.

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sha2::{Digest, Sha256};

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

    fn cache_size(&self) -> usize {
        0
    }
}

/// In-memory replay store for single-process validation and tests.
#[derive(Debug)]
pub struct InMemoryReplayStore {
    seen: Mutex<HashMap<String, i64>>,
    calls_since_sweep: Mutex<usize>,
    pub max_seen: usize,
    pub sweep_every: usize,
}

impl Default for InMemoryReplayStore {
    fn default() -> Self {
        Self::new(1024, 256)
    }
}

impl InMemoryReplayStore {
    pub fn new(max_seen: usize, sweep_every: usize) -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
            calls_since_sweep: Mutex::new(0),
            max_seen,
            sweep_every: sweep_every.max(1),
        }
    }

    fn sweep_expired(&self, seen: &mut HashMap<String, i64>, now: i64) {
        seen.retain(|_, exp| *exp >= now);
    }
}

impl ReplayStore for InMemoryReplayStore {
    fn check_and_record(&self, jti: &str, exp: i64, now: i64) -> Result<(), ReplayError> {
        if jti.trim().is_empty() {
            return Err(ReplayError::new(ReplayErrorKind::InvalidRequest, "jti must not be empty"));
        }

        let mut seen = self.seen.lock().map_err(|_| replay_store_unavailable())?;
        if seen.contains_key(jti) {
            return Err(ReplayError::new(
                ReplayErrorKind::ReplayDetected,
                "actor_token replay detected",
            ));
        }

        let mut calls_since_sweep =
            self.calls_since_sweep.lock().map_err(|_| replay_store_unavailable())?;
        *calls_since_sweep += 1;
        if *calls_since_sweep >= self.sweep_every {
            self.sweep_expired(&mut seen, now);
            *calls_since_sweep = 0;
        }

        if seen.len() >= self.max_seen {
            self.sweep_expired(&mut seen, now);
        }
        if seen.len() >= self.max_seen {
            return Err(ReplayError::new(
                ReplayErrorKind::StoreFull,
                "replay store full, retry shortly",
            ));
        }

        seen.insert(jti.to_string(), exp);
        Ok(())
    }

    fn cache_size(&self) -> usize {
        self.seen.lock().map(|seen| seen.len()).unwrap_or(0)
    }
}

/// File-backed replay store for multi-replica deployments sharing a POSIX directory.
///
/// The caller-controlled replay key is hashed before it becomes a filename. Recording
/// uses `create_new` so two processes racing on the same key get exactly one winner.
#[derive(Debug)]
pub struct FileReplayStore {
    dir: PathBuf,
    max_seen: usize,
    sweep_every: usize,
    calls_since_sweep: Mutex<usize>,
}

impl FileReplayStore {
    pub fn new(
        dir: impl Into<PathBuf>,
        max_seen: usize,
        sweep_every: usize,
    ) -> Result<Self, ReplayError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|_| replay_store_unavailable())?;
        if !dir.is_dir() {
            return Err(replay_store_unavailable());
        }
        Ok(Self {
            dir,
            max_seen,
            sweep_every: sweep_every.max(1),
            calls_since_sweep: Mutex::new(0),
        })
    }

    fn path_for_jti(&self, jti: &str) -> PathBuf {
        self.dir.join(replay_filename(jti))
    }

    fn sweep_expired(&self, now: i64) -> Result<(), ReplayError> {
        let entries = fs::read_dir(&self.dir).map_err(|_| replay_store_unavailable())?;
        for entry in entries {
            let entry = entry.map_err(|_| replay_store_unavailable())?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if read_exp(&path).is_some_and(|exp| exp < now) {
                remove_replay_file(&path)?;
            }
        }
        Ok(())
    }

    fn maybe_sweep(&self, now: i64) -> Result<(), ReplayError> {
        let mut calls_since_sweep =
            self.calls_since_sweep.lock().map_err(|_| replay_store_unavailable())?;
        *calls_since_sweep += 1;
        if *calls_since_sweep >= self.sweep_every {
            self.sweep_expired(now)?;
            *calls_since_sweep = 0;
        }
        Ok(())
    }

    fn active_entry_count(&self) -> Result<usize, ReplayError> {
        let entries = fs::read_dir(&self.dir).map_err(|_| replay_store_unavailable())?;
        let mut count = 0;
        for entry in entries {
            let entry = entry.map_err(|_| replay_store_unavailable())?;
            if entry.path().is_file() {
                count += 1;
            }
        }
        Ok(count)
    }
}

impl ReplayStore for FileReplayStore {
    fn check_and_record(&self, jti: &str, exp: i64, now: i64) -> Result<(), ReplayError> {
        if jti.trim().is_empty() {
            return Err(ReplayError::new(ReplayErrorKind::InvalidRequest, "jti must not be empty"));
        }

        self.maybe_sweep(now)?;
        if self.active_entry_count()? >= self.max_seen {
            self.sweep_expired(now)?;
        }
        if self.active_entry_count()? >= self.max_seen {
            return Err(ReplayError::new(
                ReplayErrorKind::StoreFull,
                "replay store full, retry shortly",
            ));
        }

        let path = self.path_for_jti(jti);
        if read_exp(&path).is_some_and(|stored_exp| stored_exp < now) {
            remove_replay_file(&path)?;
        }

        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                writeln!(file, "{exp}").map_err(|_| replay_store_unavailable())?;
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => Err(ReplayError::new(
                ReplayErrorKind::ReplayDetected,
                "actor_token replay detected",
            )),
            Err(_) => Err(replay_store_unavailable()),
        }
    }

    fn cache_size(&self) -> usize {
        self.active_entry_count().unwrap_or(0)
    }
}

fn replay_store_unavailable() -> ReplayError {
    ReplayError::new(ReplayErrorKind::StoreFull, "replay store unavailable, retry shortly")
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
        Self::new(InMemoryReplayStore::default())
    }

    pub fn check_and_record(&self, jti: &str, exp: i64, now: i64) -> Result<(), ReplayError> {
        self.store.check_and_record(jti, exp, now)
    }

    pub fn cache_size(&self) -> usize {
        self.store.cache_size()
    }
}

// ---------------------------------------------------------------------------
// Revocation deny-list (#62) — mirrors ReplayStore so a token revoked on one
// replica is honored on every replica that shares the backend. Unlike replay
// (record-once / reject-duplicate), revocation is set-then-query: `revoke`
// marks a key revoked until its `exp`, `is_revoked` queries it.
//
// RFC 7009 §2.1: revocation "takes place immediately, and the token cannot be
// used again after the revocation. In practice, there could be a propagation
// delay ... in which some servers know about the invalidation while others do
// not. Implementations SHOULD minimize that window." An in-process deny-list
// leaves that window unbounded at >1 replica (revoke on pod A never reaches B);
// a shared file backend closes it. On backend error the caller fails closed,
// matching RFC 7009 §2.2.1 (a 503 means "the client must assume the token still
// exists").
// ---------------------------------------------------------------------------

/// Shared revocation deny-list behavior for issued tokens.
pub trait RevocationStore: Send + Sync {
    /// Mark `key` revoked until `exp`. Idempotent. `max_seen` bounds the store.
    fn revoke(&self, key: &str, exp: i64, now: i64, max_seen: usize) -> Result<(), ReplayError>;

    /// Whether `key` is currently revoked. Returns `Err` if the backend is
    /// unavailable so the caller can fail closed (treat as revoked).
    fn is_revoked(&self, key: &str, now: i64) -> Result<bool, ReplayError>;

    fn cache_size(&self) -> usize {
        0
    }
}

/// In-memory revocation store for single-process validation and tests.
#[derive(Debug, Default)]
pub struct InMemoryRevocationStore {
    revoked: Mutex<HashMap<String, i64>>,
}

impl InMemoryRevocationStore {
    pub fn new() -> Self {
        Self { revoked: Mutex::new(HashMap::new()) }
    }
}

impl RevocationStore for InMemoryRevocationStore {
    fn revoke(&self, key: &str, exp: i64, now: i64, max_seen: usize) -> Result<(), ReplayError> {
        let mut revoked = self.revoked.lock().map_err(|_| revocation_store_unavailable())?;
        revoked.retain(|_, stored| *stored >= now);
        if !revoked.contains_key(key) && revoked.len() >= max_seen {
            return Err(ReplayError::new(
                ReplayErrorKind::StoreFull,
                "revocation store full, retry shortly",
            ));
        }
        revoked.insert(key.to_string(), exp);
        Ok(())
    }

    fn is_revoked(&self, key: &str, now: i64) -> Result<bool, ReplayError> {
        let mut revoked = self.revoked.lock().map_err(|_| revocation_store_unavailable())?;
        revoked.retain(|_, stored| *stored >= now);
        Ok(revoked.contains_key(key))
    }

    fn cache_size(&self) -> usize {
        self.revoked.lock().map(|r| r.len()).unwrap_or(0)
    }
}

/// File-backed revocation store for multi-replica deployments sharing a POSIX
/// directory (e.g. an RWX volume), mirroring `FileReplayStore` (#62).
///
/// The caller-controlled key is hashed before it becomes a filename; the file
/// content is the `exp`. A token revoked on one replica writes a file the other
/// replicas see, so revocation is honored fleet-wide instead of per-process.
#[derive(Debug)]
pub struct FileRevocationStore {
    dir: PathBuf,
    max_seen: usize,
}

impl FileRevocationStore {
    pub fn new(dir: impl Into<PathBuf>, max_seen: usize) -> Result<Self, ReplayError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(|_| revocation_store_unavailable())?;
        if !dir.is_dir() {
            return Err(revocation_store_unavailable());
        }
        Ok(Self { dir, max_seen: max_seen.max(1) })
    }

    fn path_for(&self, key: &str) -> PathBuf {
        self.dir.join(revocation_filename(key))
    }

    fn sweep_expired(&self, now: i64) -> Result<(), ReplayError> {
        let entries = fs::read_dir(&self.dir).map_err(|_| revocation_store_unavailable())?;
        for entry in entries {
            let entry = entry.map_err(|_| revocation_store_unavailable())?;
            let path = entry.path();
            if path.is_file() && read_exp(&path).is_some_and(|exp| exp < now) {
                let _ = fs::remove_file(&path);
            }
        }
        Ok(())
    }

    fn active_count(&self) -> Result<usize, ReplayError> {
        let entries = fs::read_dir(&self.dir).map_err(|_| revocation_store_unavailable())?;
        Ok(entries.filter_map(Result::ok).filter(|e| e.path().is_file()).count())
    }
}

impl RevocationStore for FileRevocationStore {
    fn revoke(&self, key: &str, exp: i64, now: i64, max_seen: usize) -> Result<(), ReplayError> {
        self.sweep_expired(now)?;
        let path = self.path_for(key);
        let bound = max_seen.max(self.max_seen);
        // Re-revoking an existing key is idempotent and never hits the bound.
        if !path.exists() && self.active_count()? >= bound {
            return Err(ReplayError::new(
                ReplayErrorKind::StoreFull,
                "revocation store full, retry shortly",
            ));
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .map_err(|_| revocation_store_unavailable())?;
        writeln!(file, "{exp}").map_err(|_| revocation_store_unavailable())?;
        Ok(())
    }

    fn is_revoked(&self, key: &str, now: i64) -> Result<bool, ReplayError> {
        let path = self.path_for(key);
        match read_exp(&path) {
            Some(exp) if exp >= now => Ok(true),
            Some(_) => {
                // expired revocation marker — clean it up, treat as not revoked
                let _ = fs::remove_file(&path);
                Ok(false)
            }
            None => Ok(false),
        }
    }

    fn cache_size(&self) -> usize {
        self.active_count().unwrap_or(0)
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
        Self::new(InMemoryRevocationStore::new())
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

    pub fn cache_size(&self) -> usize {
        self.store.cache_size()
    }
}

fn revocation_store_unavailable() -> ReplayError {
    ReplayError::new(ReplayErrorKind::StoreFull, "revocation store unavailable, retry shortly")
}

fn revocation_filename(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sts-revocation-file-v1");
    hasher.update([0]);
    hasher.update(key.as_bytes());
    format!("{}.rev", hex_lower(&hasher.finalize()))
}

/// Build the bounded replay key for a DPoP proof.
///
/// RFC 9449 makes the proof `jti` single-use per holder key. Hashing
/// `jkt || NUL || jti` keeps the replay-store key fixed-size even though both
/// values are caller-controlled.
pub fn dpop_replay_key(jkt: &str, jti: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(jkt.as_bytes());
    hasher.update([0]);
    hasher.update(jti.as_bytes());
    format!("dpop:{}", hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn replay_filename(jti: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sts-replay-file-v1");
    hasher.update([0]);
    hasher.update(jti.as_bytes());
    format!("{}.jti", hex_lower(&hasher.finalize()))
}

fn read_exp(path: &Path) -> Option<i64> {
    let mut content = String::new();
    let mut file = OpenOptions::new().read(true).open(path).ok()?;
    file.read_to_string(&mut content).ok()?;
    content.trim().parse::<i64>().ok()
}

fn remove_replay_file(path: &Path) -> Result<(), ReplayError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(replay_store_unavailable()),
    }
}

#[cfg(test)]
mod tests;
