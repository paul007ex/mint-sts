use super::*;
use serde::Serialize;
use tracing::info;

/// Shared HTTP runtime state.
#[derive(Clone)]
pub struct HttpState {
    pub config: RuntimeConfig,
    pub signer: Arc<dyn JoseSigner>,
    pub published_jwks: JwksDocument,
    pub subject_jwks: JwksDocument,
    pub actor_jwks: JwksDocument,
    pub client_jwks: JwksDocument,
    pub replay: Arc<ReplayPolicy>,
    pub(crate) revocations: Arc<RevocationState>,
    pub(crate) metrics: Arc<MetricsState>,
    audit: AuditTrail,
}

impl HttpState {
    pub fn new<S>(
        config: RuntimeConfig,
        signer: S,
        subject_jwks: JwksDocument,
        actor_jwks: JwksDocument,
        client_jwks: JwksDocument,
        replay: ReplayPolicy,
    ) -> Self
    where
        S: JoseSigner + 'static,
    {
        let published_jwks = signer.public_jwks();
        Self::new_with_published_jwks(
            config,
            signer,
            published_jwks,
            subject_jwks,
            actor_jwks,
            client_jwks,
            replay,
        )
    }

    pub fn new_with_published_jwks<S>(
        config: RuntimeConfig,
        signer: S,
        published_jwks: JwksDocument,
        subject_jwks: JwksDocument,
        actor_jwks: JwksDocument,
        client_jwks: JwksDocument,
        replay: ReplayPolicy,
    ) -> Self
    where
        S: JoseSigner + 'static,
    {
        Self::new_with_signer_arc(
            config,
            Arc::new(signer),
            published_jwks,
            subject_jwks,
            actor_jwks,
            client_jwks,
            replay,
        )
    }

    pub fn new_with_signer_arc(
        config: RuntimeConfig,
        signer: Arc<dyn JoseSigner>,
        published_jwks: JwksDocument,
        subject_jwks: JwksDocument,
        actor_jwks: JwksDocument,
        client_jwks: JwksDocument,
        replay: ReplayPolicy,
    ) -> Self {
        let audit = AuditTrail::new(config.audit_hash_chain);
        Self {
            config,
            signer,
            published_jwks,
            subject_jwks,
            actor_jwks,
            client_jwks,
            replay: Arc::new(replay),
            // Default to in-process revocation; build_state_from_config swaps in
            // the configured (possibly shared/file) backend for production (#62).
            revocations: Arc::new(RevocationState::new(RevocationPolicy::in_memory())),
            metrics: Arc::new(MetricsState::default()),
            audit,
        }
    }

    pub(crate) fn token_endpoint(&self) -> String {
        format!("{}/token", self.config.our_issuer.trim_end_matches('/'))
    }

    pub(crate) fn jwks_uri(&self) -> String {
        format!("{}/jwks", self.config.our_issuer.trim_end_matches('/'))
    }

    pub(crate) fn introspection_endpoint(&self) -> String {
        format!("{}/introspect", self.config.our_issuer.trim_end_matches('/'))
    }

    pub(crate) fn revocation_endpoint(&self) -> String {
        format!("{}/revoke", self.config.our_issuer.trim_end_matches('/'))
    }

    pub(crate) async fn is_ready(&self) -> bool {
        !self.signer.public_jwks().keys.is_empty()
            && !self.published_jwks.keys.is_empty()
            && !self.subject_jwks.keys.is_empty()
            && self.replay.health_check().await.is_ok()
            && self.revocations.health_check().await.is_ok()
    }

    pub(crate) fn issuer_path(&self) -> Option<String> {
        let parsed = Url::parse(&self.config.our_issuer).ok()?;
        let path = parsed.path().trim_end_matches('/');
        (!path.is_empty()).then(|| path.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EffectiveExchangeMode {
    Delegation,
    Impersonation,
}

pub(crate) struct VerifiedExchange {
    pub(crate) subject_claims: SubjectTokenClaims,
    pub(crate) subject_sub: String,
    pub(crate) target: String,
    pub(crate) scope: String,
    pub(crate) client_claims: Option<AssertionClaims>,
    pub(crate) dpop_binding: Option<DpopBinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigningDecision {
    pub(crate) alg: String,
    pub(crate) pqc_fallback: bool,
    pub(crate) pqc_fallback_reason: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ExchangeAuditEvent {
    pub(crate) timestamp: i64,
    pub(crate) mode: &'static str,
    pub(crate) decision: &'static str,
    pub(crate) reason: String,
    pub(crate) subject_sub: Option<String>,
    pub(crate) actor_sub: Option<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) target: Option<String>,
    pub(crate) scope: Option<String>,
    pub(crate) jti: Option<String>,
}

#[derive(Debug, Default)]
struct AuditChainState {
    sequence: u64,
    previous_hash: Option<String>,
    event_count: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct AuditTrail {
    enabled: bool,
    chain: Option<Arc<Mutex<AuditChainState>>>,
    #[cfg(test)]
    records: Arc<Mutex<Vec<ExchangeAuditEvent>>>,
}

impl AuditTrail {
    fn new(enabled: bool) -> Self {
        let chain =
            if enabled { Some(Arc::new(Mutex::new(AuditChainState::default()))) } else { None };
        Self {
            enabled,
            chain,
            #[cfg(test)]
            records: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(crate) fn record_exchange(&self, event: &ExchangeAuditEvent) {
        #[cfg(test)]
        {
            if let Ok(mut records) = self.records.lock() {
                records.push(event.clone());
            }
        }
        if self.enabled {
            self.record_chained_exchange(event);
            return;
        }

        emit_exchange_audit_plain(event, None, None, None);
    }

    fn record_chained_exchange(&self, event: &ExchangeAuditEvent) {
        let (sequence, previous_hash, chain_hash) = match self.chain.as_ref() {
            Some(chain) => {
                let mut chain_state = chain.lock().unwrap_or_else(|err| err.into_inner());
                chain_state.event_count = chain_state.event_count.saturating_add(1);
                let previous_hash = chain_state.previous_hash.clone();
                chain_state.sequence = chain_state.sequence.saturating_add(1);
                let sequence = chain_state.sequence;

                let event_bytes = serde_json::to_vec(event).unwrap_or_else(|_| {
                    format!(
                        "{}|{}|{:?}|{:?}",
                        event.timestamp, event.mode, event.decision, event.reason
                    )
                    .into_bytes()
                });

                let chain_input = match &previous_hash {
                    Some(previous) => [previous.as_bytes(), b"|", &event_bytes[..], b"|"].concat(),
                    None => [b"<init>|", &event_bytes[..], b"|"].concat(),
                };

                let mut hasher = Sha256::new();
                hasher.update(&chain_input);
                hasher.update(sequence.to_be_bytes());
                let chain_hash = hex_lower(&hasher.finalize());

                chain_state.previous_hash = Some(chain_hash.clone());
                (sequence, previous_hash, Some(chain_hash))
            }
            None => (0, None, None),
        };

        emit_exchange_audit_plain(
            event,
            Some(sequence),
            previous_hash.as_deref(),
            chain_hash.as_deref(),
        );
    }
}

fn emit_exchange_audit_plain(
    event: &ExchangeAuditEvent,
    sequence: Option<u64>,
    previous_hash: Option<&str>,
    chain_hash: Option<&str>,
) {
    let decision = event.decision;
    let mode = event.mode;
    let reason = &event.reason;
    let subject_sub = event.subject_sub.as_deref().unwrap_or("<unknown>");
    let actor_sub = event.actor_sub.as_deref().unwrap_or("<unknown>");
    let client_id = event.client_id.as_deref().unwrap_or("<unknown>");
    let target = event.target.as_deref().unwrap_or("<unknown>");
    let scope = event.scope.as_deref().unwrap_or("<none>");
    let jti = event.jti.as_deref().unwrap_or("<none>");
    let previous_hash = previous_hash.unwrap_or("<none>");
    let chain_hash = chain_hash.unwrap_or("<none>");

    if let Some(sequence) = sequence {
        info!(
            target: "qumint-sts-audit",
            event_class = "exchange",
            decision = decision,
            mode = mode,
            reason = reason,
            subject_sub = subject_sub,
            actor_sub = actor_sub,
            client_id = client_id,
            target = target,
            scope = scope,
            jti = jti,
            timestamp = event.timestamp,
            audit_sequence = sequence,
            audit_chain_prev_hash = previous_hash,
            audit_chain_hash = chain_hash,
        );
        return;
    }

    info!(
        target: "qumint-sts-audit",
        event_class = "exchange",
        decision = decision,
        mode = mode,
        reason = reason,
        subject_sub = subject_sub,
        actor_sub = actor_sub,
        client_id = client_id,
        target = target,
        scope = scope,
        jti = jti,
        timestamp = event.timestamp,
    );
}

impl HttpState {
    pub(crate) fn record_exchange_audit(&self, event: &ExchangeAuditEvent) {
        self.audit.record_exchange(event);
    }

    #[cfg(test)]
    pub(crate) fn audit_chain_sequence(&self) -> Option<u64> {
        self.audit
            .chain
            .as_ref()
            .and_then(|chain| chain.lock().ok().map(|chain_state| chain_state.sequence))
    }

    #[cfg(test)]
    pub(crate) fn audit_chain_previous_hash(&self) -> Option<String> {
        match self.audit.chain.as_ref() {
            Some(chain) => {
                chain.lock().ok().and_then(|chain_state| chain_state.previous_hash.clone())
            }
            None => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn audit_chain_event_count(&self) -> u64 {
        self.audit
            .chain
            .as_ref()
            .and_then(|chain| chain.lock().ok().map(|chain_state| chain_state.event_count))
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn audit_events(&self) -> Vec<ExchangeAuditEvent> {
        self.audit.records.lock().map_or_else(|_| Vec::new(), |records| records.clone())
    }
}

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
        // Fail-closed: backend error → treat as revoked.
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

#[derive(Default)]
pub(crate) struct MetricsState {
    pub(crate) exchanges_minted: AtomicU64,
    pub(crate) exchanges_denied: AtomicU64,
    pub(crate) denials: Mutex<std::collections::BTreeMap<&'static str, u64>>,
    pub(crate) signing_algs: Mutex<std::collections::BTreeMap<(String, bool), u64>>,
}

impl MetricsState {
    pub(crate) fn record_exchange<T>(&self, result: &Result<T, HttpError>) {
        match result {
            Ok(_) => {
                self.exchanges_minted.fetch_add(1, Ordering::Relaxed);
            }
            Err(err) => {
                self.exchanges_denied.fetch_add(1, Ordering::Relaxed);
                if let Some(error) = err.error
                    && let Ok(mut denials) = self.denials.lock()
                {
                    *denials.entry(error).or_insert(0) += 1;
                }
            }
        }
    }

    pub(crate) fn record_signing(&self, decision: &SigningDecision) {
        if let Ok(mut signing_algs) = self.signing_algs.lock() {
            *signing_algs.entry((decision.alg.clone(), decision.pqc_fallback)).or_insert(0) += 1;
        }
    }

    pub(crate) fn render(&self, replay_cache_size: usize) -> String {
        let minted = self.exchanges_minted.load(Ordering::Relaxed);
        let denied = self.exchanges_denied.load(Ordering::Relaxed);
        let denials = self.denials.lock().map(|denials| denials.clone()).unwrap_or_default();
        let signing_algs =
            self.signing_algs.lock().map(|signing_algs| signing_algs.clone()).unwrap_or_default();
        let mut output = String::new();
        output.push_str(
            "# HELP sts_exchanges_total Total token exchange outcomes (minted = success, denied = any OAuth error)\n",
        );
        output.push_str("# TYPE sts_exchanges_total counter\n");
        output.push_str(&format!("sts_exchanges_total{{result=\"minted\"}} {minted}\n"));
        output.push_str(&format!("sts_exchanges_total{{result=\"denied\"}} {denied}\n"));
        output.push_str(
            "# HELP sts_denials_total Token exchange denials labelled by OAuth error code\n",
        );
        output.push_str("# TYPE sts_denials_total counter\n");
        for (error, count) in denials {
            output.push_str(&format!(
                "sts_denials_total{{error=\"{}\"}} {count}\n",
                escape_prometheus_label(error)
            ));
        }
        output.push_str(
            "# HELP sts_token_signing_alg_total Minted token signing algorithms selected by STS policy\n",
        );
        output.push_str("# TYPE sts_token_signing_alg_total counter\n");
        for ((alg, pqc_fallback), count) in signing_algs {
            output.push_str(&format!(
                "sts_token_signing_alg_total{{alg=\"{}\",pqc_fallback=\"{}\"}} {count}\n",
                escape_prometheus_label(&alg),
                pqc_fallback
            ));
        }
        output.push_str(
            "# HELP sts_replay_cache_size Unexpired jtis currently held in the active replay cache\n",
        );
        output.push_str("# TYPE sts_replay_cache_size gauge\n");
        output.push_str(&format!("sts_replay_cache_size {replay_cache_size}\n"));
        output
    }
}

pub(crate) fn escape_prometheus_label(value: &str) -> String {
    value.replace('\\', r"\\").replace('"', r#"\""#).replace('\n', r"\n")
}
