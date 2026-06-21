use std::time::Duration;

use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use sha2::{Digest, Sha256};

use crate::model::{ReplayError, ReplayErrorKind, ReplayFuture, ReplayStore, RevocationStore};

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
    manager: ConnectionManager,
    key_prefix: String,
}

impl RedisReplayStore {
    pub async fn new(config: RedisStateConfig) -> Result<Self, ReplayError> {
        let client = redis::Client::open(config.url).map_err(|_| redis_store_unavailable())?;
        let manager = client
            .get_connection_manager_with_config(connection_manager_config(config.timeout))
            .await
            .map_err(|_| redis_store_unavailable())?;
        let store = Self { manager, key_prefix: validate_key_prefix(&config.key_prefix)? };
        store.ping().await?;
        Ok(store)
    }

    async fn ping(&self) -> Result<(), ReplayError> {
        let mut con = self.manager.clone();
        let response: String = redis::cmd("PING")
            .query_async(&mut con)
            .await
            .map_err(|_| redis_store_unavailable())?;
        if response == "PONG" { Ok(()) } else { Err(redis_store_unavailable()) }
    }
}

impl ReplayStore for RedisReplayStore {
    fn check_and_record<'a>(&'a self, jti: &'a str, exp: i64, now: i64) -> ReplayFuture<'a, ()> {
        Box::pin(async move {
            if jti.trim().is_empty() {
                return Err(ReplayError::new(
                    ReplayErrorKind::InvalidRequest,
                    "jti must not be empty",
                ));
            }
            let ttl = ttl_seconds(exp, now)?;
            let key = redis_key(&self.key_prefix, "replay", jti);
            let mut con = self.manager.clone();
            let inserted: Option<String> = redis::cmd("SET")
                .arg(&key)
                .arg("1")
                .arg("EX")
                .arg(ttl)
                .arg("NX")
                .query_async(&mut con)
                .await
                .map_err(|_| redis_store_unavailable())?;
            match inserted.as_deref() {
                Some("OK") => Ok(()),
                None => Err(ReplayError::new(
                    ReplayErrorKind::ReplayDetected,
                    "actor_token replay detected",
                )),
                Some(_) => Err(redis_store_unavailable()),
            }
        })
    }

    fn health_check(&self) -> ReplayFuture<'_, ()> {
        Box::pin(async move { self.ping().await })
    }
}

/// Redis/Valkey revocation store using exp-bounded keys.
#[derive(Debug)]
pub struct RedisRevocationStore {
    manager: ConnectionManager,
    key_prefix: String,
}

impl RedisRevocationStore {
    pub async fn new(config: RedisStateConfig) -> Result<Self, ReplayError> {
        let client = redis::Client::open(config.url).map_err(|_| redis_store_unavailable())?;
        let manager = client
            .get_connection_manager_with_config(connection_manager_config(config.timeout))
            .await
            .map_err(|_| redis_store_unavailable())?;
        let store = Self { manager, key_prefix: validate_key_prefix(&config.key_prefix)? };
        store.ping().await?;
        Ok(store)
    }

    async fn ping(&self) -> Result<(), ReplayError> {
        let mut con = self.manager.clone();
        let response: String = redis::cmd("PING")
            .query_async(&mut con)
            .await
            .map_err(|_| redis_store_unavailable())?;
        if response == "PONG" { Ok(()) } else { Err(redis_store_unavailable()) }
    }
}

impl RevocationStore for RedisRevocationStore {
    fn revoke<'a>(
        &'a self,
        key: &'a str,
        exp: i64,
        now: i64,
        _max_seen: usize,
    ) -> ReplayFuture<'a, ()> {
        Box::pin(async move {
            let ttl = ttl_seconds(exp, now)?;
            let redis_key = redis_key(&self.key_prefix, "revocation", key);
            let mut con = self.manager.clone();
            let response: String = redis::cmd("SET")
                .arg(&redis_key)
                .arg("1")
                .arg("EX")
                .arg(ttl)
                .query_async(&mut con)
                .await
                .map_err(|_| redis_store_unavailable())?;
            if response == "OK" { Ok(()) } else { Err(redis_store_unavailable()) }
        })
    }

    fn is_revoked<'a>(&'a self, key: &'a str, _now: i64) -> ReplayFuture<'a, bool> {
        Box::pin(async move {
            let redis_key = redis_key(&self.key_prefix, "revocation", key);
            let mut con = self.manager.clone();
            let exists: i64 = redis::cmd("EXISTS")
                .arg(&redis_key)
                .query_async(&mut con)
                .await
                .map_err(|_| redis_store_unavailable())?;
            Ok(exists > 0)
        })
    }

    fn health_check(&self) -> ReplayFuture<'_, ()> {
        Box::pin(async move { self.ping().await })
    }
}

fn connection_manager_config(timeout: Duration) -> ConnectionManagerConfig {
    ConnectionManagerConfig::new()
        .set_connection_timeout(Some(timeout))
        .set_response_timeout(Some(timeout))
        .set_number_of_retries(0)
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

    #[tokio::test]
    #[ignore = "requires STS_REDIS_TEST_URL pointing at a disposable Redis/Valkey instance"]
    async fn redis_live_shared_state_round_trips() -> Result<(), Box<dyn std::error::Error>> {
        let url = std::env::var("STS_REDIS_TEST_URL")?;
        let config = RedisStateConfig {
            url,
            key_prefix: format!("qumint-test-{}", std::process::id()),
            timeout: Duration::from_millis(1_000),
        };
        let replay = RedisReplayStore::new(config.clone()).await?;
        replay.check_and_record("actor-jti", 60, 1).await?;
        let err = replay.check_and_record("actor-jti", 60, 1).await.unwrap_err();
        assert_eq!(err.kind, ReplayErrorKind::ReplayDetected);

        let revocations = RedisRevocationStore::new(config).await?;
        assert!(!revocations.is_revoked("token-key", 1).await?);
        revocations.revoke("token-key", 60, 1, 1024).await?;
        assert!(revocations.is_revoked("token-key", 1).await?);
        Ok(())
    }
}
