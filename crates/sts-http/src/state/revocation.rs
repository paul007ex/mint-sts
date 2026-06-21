use super::*;

/// Revocation deny-list boundary (#62). Wraps the shared `RevocationPolicy`
/// (in-memory or file-backed) so a token revoked on one replica is honored on
/// every replica that shares the backend directory. The token is hashed to a
/// stable key before it reaches the store.
pub(crate) struct RevocationState {
    pub(crate) policy: RevocationPolicy,
}

impl RevocationState {
    pub(crate) fn new(policy: RevocationPolicy) -> Self {
        Self { policy }
    }

    pub(crate) async fn revoke(
        &self,
        token: &str,
        exp: i64,
        now: i64,
        max_seen: usize,
    ) -> Result<(), HttpError> {
        let key = revocation_key(token);
        self.policy.revoke(&key, exp, now, max_seen).await.map_err(|_| {
            HttpError::service_unavailable("revocation store unavailable, retry shortly")
        })
    }

    pub(crate) async fn is_revoked_or_unavailable(&self, token: &str, now: i64) -> bool {
        // Fail-closed: backend error means treat as revoked.
        let key = revocation_key(token);
        self.policy.is_revoked_or_unavailable(&key, now).await
    }

    pub(crate) async fn health_check(&self) -> Result<(), ReplayError> {
        self.policy.health_check().await
    }
}

fn revocation_key(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"sts-revocation-v1");
    hasher.update([0]);
    hasher.update(token.as_bytes());
    hex_lower(&hasher.finalize())
}
