use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::model::{ReplayError, ReplayErrorKind, ReplayFuture, ReplayStore};

/// In-memory replay store for single-process validation and tests.
#[derive(Debug)]
pub struct InMemoryReplayStore {
    pub(crate) seen: Mutex<HashMap<String, i64>>,
    pub(crate) calls_since_sweep: Mutex<usize>,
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
    fn check_and_record<'a>(&'a self, jti: &'a str, exp: i64, now: i64) -> ReplayFuture<'a, ()> {
        Box::pin(async move {
            if jti.trim().is_empty() {
                return Err(ReplayError::new(
                    ReplayErrorKind::InvalidRequest,
                    "jti must not be empty",
                ));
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
        })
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
    fn check_and_record<'a>(&'a self, jti: &'a str, exp: i64, now: i64) -> ReplayFuture<'a, ()> {
        Box::pin(async move {
            if jti.trim().is_empty() {
                return Err(ReplayError::new(
                    ReplayErrorKind::InvalidRequest,
                    "jti must not be empty",
                ));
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
                    file.sync_all().map_err(|_| replay_store_unavailable())?;
                    Ok(())
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => Err(ReplayError::new(
                    ReplayErrorKind::ReplayDetected,
                    "actor_token replay detected",
                )),
                Err(_) => Err(replay_store_unavailable()),
            }
        })
    }

    fn cache_size(&self) -> usize {
        self.active_entry_count().unwrap_or(0)
    }

    fn health_check(&self) -> ReplayFuture<'_, ()> {
        Box::pin(async move {
            if !self.dir.is_dir() {
                return Err(replay_store_unavailable());
            }
            let path = self.dir.join(health_probe_filename("replay"));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    writeln!(file, "ok").map_err(|_| replay_store_unavailable())?;
                    file.sync_all().map_err(|_| replay_store_unavailable())?;
                }
                Err(_) => return Err(replay_store_unavailable()),
            }
            remove_replay_file(&path)
        })
    }
}

fn replay_store_unavailable() -> ReplayError {
    ReplayError::new(ReplayErrorKind::StoreFull, "replay store unavailable, retry shortly")
}

fn replay_filename(jti: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sts-replay-file-v1");
    hasher.update([0]);
    hasher.update(jti.as_bytes());
    format!("{}.jti", hex_lower(&hasher.finalize()))
}

/// Build the bounded replay key for a DPoP proof.
///
/// RFC 9449 makes the proof `jti` single-use per holder key. Hashing
/// `issuer || NUL || jkt || NUL || jti` keeps the replay-store key fixed-size
/// even though the values are caller-controlled, and prevents independent STS
/// issuers from sharing one replay namespace by accident.
pub fn dpop_replay_key(issuer: &str, jkt: &str, jti: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sts-dpop-replay-v2");
    hasher.update([0]);
    hasher.update(issuer.as_bytes());
    hasher.update([0]);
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

fn health_probe_filename(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!(".sts-{label}-health-{}-{nanos}.tmp", std::process::id())
}
