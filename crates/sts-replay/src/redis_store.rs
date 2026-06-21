use std::time::Duration;

use redis::Connection;
use sha2::{Digest, Sha256};

use crate::model::{ReplayError, ReplayErrorKind, ReplayStore, RevocationStore};

/// Redis/Valkey shared-state connection settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisStateConfig {
    pub url: String,
    pub key_prefix: String,
    pub timeout: Duration,
}

/// Redis/Valkey replay store using atomic SET NX with expiry.
#[derive(Debug)]
pub struct RedisReplayStore {
    client: redis::Client,
    key_prefix: String,
    timeout: Duration,
}

impl RedisReplayStore {
    pub fn new(config: RedisStateConfig) -> Result<Self, ReplayError> {
        let store = Self {
            client: redis::Client::open(config.url).map_err(|_| redis_store_unavailable())?,
            key_prefix: validate_key_prefix(&config.key_prefix)?,
            timeout: config.timeout,
        };
        store.ping()?;
        Ok(store)
    }

    fn connection(&self) -> Result<Connection, ReplayError> {
        let con = self
            .client
            .get_connection_with_timeout(self.timeout)
            .map_err(|_| redis_store_unavailable())?;
        con.set_read_timeout(Some(self.timeout)).map_err(|_| redis_store_unavailable())?;
        con.set_write_timeout(Some(self.timeout)).map_err(|_| redis_store_unavailable())?;
        Ok(con)
    }

    fn ping(&self) -> Result<(), ReplayError> {
        let mut con = self.connection()?;
        let response: String =
            redis::cmd("PING").query(&mut con).map_err(|_| redis_store_unavailable())?;
        if response == "PONG" { Ok(()) } else { Err(redis_store_unavailable()) }
    }
}

impl ReplayStore for RedisReplayStore {
    fn check_and_record(&self, jti: &str, exp: i64, now: i64) -> Result<(), ReplayError> {
        if jti.trim().is_empty() {
            return Err(ReplayError::new(ReplayErrorKind::InvalidRequest, "jti must not be empty"));
        }
        let ttl = ttl_seconds(exp, now)?;
        let key = redis_key(&self.key_prefix, "replay", jti);
        let mut con = self.connection()?;
        let inserted: Option<String> = redis::cmd("SET")
            .arg(&key)
            .arg("1")
            .arg("EX")
            .arg(ttl)
            .arg("NX")
            .query(&mut con)
            .map_err(|_| redis_store_unavailable())?;
        match inserted.as_deref() {
            Some("OK") => Ok(()),
            None => Err(ReplayError::new(
                ReplayErrorKind::ReplayDetected,
                "actor_token replay detected",
            )),
            Some(_) => Err(redis_store_unavailable()),
        }
    }

    fn health_check(&self) -> Result<(), ReplayError> {
        self.ping()
    }
}

/// Redis/Valkey revocation store using exp-bounded keys.
#[derive(Debug)]
pub struct RedisRevocationStore {
    client: redis::Client,
    key_prefix: String,
    timeout: Duration,
}

impl RedisRevocationStore {
    pub fn new(config: RedisStateConfig) -> Result<Self, ReplayError> {
        let store = Self {
            client: redis::Client::open(config.url).map_err(|_| redis_store_unavailable())?,
            key_prefix: validate_key_prefix(&config.key_prefix)?,
            timeout: config.timeout,
        };
        store.ping()?;
        Ok(store)
    }

    fn connection(&self) -> Result<Connection, ReplayError> {
        let con = self
            .client
            .get_connection_with_timeout(self.timeout)
            .map_err(|_| redis_store_unavailable())?;
        con.set_read_timeout(Some(self.timeout)).map_err(|_| redis_store_unavailable())?;
        con.set_write_timeout(Some(self.timeout)).map_err(|_| redis_store_unavailable())?;
        Ok(con)
    }

    fn ping(&self) -> Result<(), ReplayError> {
        let mut con = self.connection()?;
        let response: String =
            redis::cmd("PING").query(&mut con).map_err(|_| redis_store_unavailable())?;
        if response == "PONG" { Ok(()) } else { Err(redis_store_unavailable()) }
    }
}

impl RevocationStore for RedisRevocationStore {
    fn revoke(&self, key: &str, exp: i64, now: i64, _max_seen: usize) -> Result<(), ReplayError> {
        let ttl = ttl_seconds(exp, now)?;
        let redis_key = redis_key(&self.key_prefix, "revocation", key);
        let mut con = self.connection()?;
        let response: String = redis::cmd("SET")
            .arg(&redis_key)
            .arg("1")
            .arg("EX")
            .arg(ttl)
            .query(&mut con)
            .map_err(|_| redis_store_unavailable())?;
        if response == "OK" { Ok(()) } else { Err(redis_store_unavailable()) }
    }

    fn is_revoked(&self, key: &str, _now: i64) -> Result<bool, ReplayError> {
        let redis_key = redis_key(&self.key_prefix, "revocation", key);
        let mut con = self.connection()?;
        let exists: i64 = redis::cmd("EXISTS")
            .arg(&redis_key)
            .query(&mut con)
            .map_err(|_| redis_store_unavailable())?;
        Ok(exists > 0)
    }

    fn health_check(&self) -> Result<(), ReplayError> {
        self.ping()
    }
}

fn ttl_seconds(exp: i64, now: i64) -> Result<u64, ReplayError> {
    let ttl = exp.checked_sub(now).ok_or_else(|| {
        ReplayError::new(ReplayErrorKind::InvalidRequest, "replay expiry is invalid")
    })?;
    if ttl <= 0 {
        return Err(ReplayError::new(
            ReplayErrorKind::InvalidRequest,
            "replay expiry must be in the future",
        ));
    }
    u64::try_from(ttl)
        .map_err(|_| ReplayError::new(ReplayErrorKind::InvalidRequest, "replay expiry is invalid"))
}

fn validate_key_prefix(prefix: &str) -> Result<String, ReplayError> {
    let prefix = prefix.trim();
    if prefix.is_empty() || prefix.len() > 64 {
        return Err(ReplayError::new(
            ReplayErrorKind::InvalidRequest,
            "Redis key prefix must be 1-64 characters",
        ));
    }
    if !prefix.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(ReplayError::new(
            ReplayErrorKind::InvalidRequest,
            "Redis key prefix contains unsupported characters",
        ));
    }
    Ok(prefix.to_string())
}

fn redis_key(prefix: &str, kind: &str, value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sts-redis-state-v1");
    hasher.update([0]);
    hasher.update(kind.as_bytes());
    hasher.update([0]);
    hasher.update(value.as_bytes());
    format!("{prefix}:{kind}:{}", hex_lower(&hasher.finalize()))
}

fn redis_store_unavailable() -> ReplayError {
    ReplayError::new(ReplayErrorKind::StoreFull, "Redis state store unavailable, retry shortly")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redis_key_hashes_raw_material() {
        let key = redis_key("qumint-prod", "replay", "raw-jti-secret");
        assert!(key.starts_with("qumint-prod:replay:"));
        assert!(!key.contains("raw-jti-secret"));
    }

    #[test]
    fn redis_key_prefix_is_restricted() {
        assert_eq!(validate_key_prefix("prod-1:_sts").unwrap(), "prod-1:_sts");
        assert!(validate_key_prefix("").is_err());
        assert!(validate_key_prefix("prod sts").is_err());
    }

    #[test]
    fn redis_ttl_must_be_positive() {
        assert_eq!(ttl_seconds(105, 100).unwrap(), 5);
        assert!(ttl_seconds(100, 100).is_err());
        assert!(ttl_seconds(99, 100).is_err());
    }
}
