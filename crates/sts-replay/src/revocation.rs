use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::model::{ReplayError, ReplayErrorKind, ReplayFuture, RevocationStore};

/// In-memory revocation store for single-process validation and tests.
#[derive(Debug, Default)]
pub struct InMemoryRevocationStore {
    revoked: std::sync::Mutex<std::collections::HashMap<String, i64>>,
}

impl InMemoryRevocationStore {
    pub fn new() -> Self {
        Self { revoked: std::sync::Mutex::new(std::collections::HashMap::new()) }
    }
}

impl RevocationStore for InMemoryRevocationStore {
    fn revoke<'a>(
        &'a self,
        key: &'a str,
        exp: i64,
        now: i64,
        max_seen: usize,
    ) -> ReplayFuture<'a, ()> {
        Box::pin(async move {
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
        })
    }

    fn is_revoked<'a>(&'a self, key: &'a str, now: i64) -> ReplayFuture<'a, bool> {
        Box::pin(async move {
            let mut revoked = self.revoked.lock().map_err(|_| revocation_store_unavailable())?;
            revoked.retain(|_, stored| *stored >= now);
            Ok(revoked.contains_key(key))
        })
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
    fn revoke<'a>(
        &'a self,
        key: &'a str,
        exp: i64,
        now: i64,
        max_seen: usize,
    ) -> ReplayFuture<'a, ()> {
        Box::pin(async move {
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
            file.sync_all().map_err(|_| revocation_store_unavailable())?;
            Ok(())
        })
    }

    fn is_revoked<'a>(&'a self, key: &'a str, now: i64) -> ReplayFuture<'a, bool> {
        Box::pin(async move {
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
        })
    }

    fn cache_size(&self) -> usize {
        self.active_count().unwrap_or(0)
    }

    fn health_check(&self) -> ReplayFuture<'_, ()> {
        Box::pin(async move {
            if !self.dir.is_dir() {
                return Err(revocation_store_unavailable());
            }
            let path = self.dir.join(health_probe_filename("revocation"));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(mut file) => {
                    writeln!(file, "ok").map_err(|_| revocation_store_unavailable())?;
                    file.sync_all().map_err(|_| revocation_store_unavailable())?;
                }
                Err(_) => return Err(revocation_store_unavailable()),
            }
            match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(_) => Err(revocation_store_unavailable()),
            }
        })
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

fn health_probe_filename(label: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!(".sts-{label}-health-{}-{nanos}.tmp", std::process::id())
}
