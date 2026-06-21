use super::*;

#[path = "state/audit.rs"]
mod audit;
#[path = "state/metrics.rs"]
mod metrics;
#[path = "state/revocation.rs"]
mod revocation;

pub(crate) use audit::{AuditTrail, ExchangeAuditEvent};
pub(crate) use metrics::MetricsState;
pub(crate) use revocation::RevocationState;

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
        self.sts_endpoints().token_endpoint
    }

    pub(crate) fn jwks_uri(&self) -> String {
        self.sts_endpoints().jwks_uri
    }

    pub(crate) fn introspection_endpoint(&self) -> String {
        self.sts_endpoints().introspection_endpoint
    }

    pub(crate) fn revocation_endpoint(&self) -> String {
        self.sts_endpoints().revocation_endpoint
    }

    fn sts_endpoints(&self) -> StsEndpoints {
        StsEndpoints::from_validated_issuer(&self.config.our_issuer)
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

    pub(crate) fn exchange_planner(&self) -> Result<ExchangePlanner, ExchangeError> {
        ExchangePlanner::from_runtime_config(&self.config, self.signer.alg())
    }
}

pub(crate) struct VerifiedExchange {
    pub(crate) subject_claims: SubjectTokenClaims,
    pub(crate) subject_sub: String,
    pub(crate) target: String,
    pub(crate) scope: String,
    pub(crate) signing_decision: SigningDecision,
    pub(crate) client_claims: Option<AssertionClaims>,
    pub(crate) dpop_binding: Option<DpopBinding>,
}

impl HttpState {
    pub(crate) fn record_exchange_audit(&self, event: &ExchangeAuditEvent) {
        self.audit.record_exchange(event);
    }

    #[cfg(test)]
    pub(crate) fn audit_chain_sequence(&self) -> Option<u64> {
        self.audit.chain_sequence()
    }

    #[cfg(test)]
    pub(crate) fn audit_chain_previous_hash(&self) -> Option<String> {
        self.audit.chain_previous_hash()
    }

    #[cfg(test)]
    pub(crate) fn audit_chain_event_count(&self) -> u64 {
        self.audit.chain_event_count()
    }

    #[cfg(test)]
    pub(crate) fn audit_events(&self) -> Vec<ExchangeAuditEvent> {
        self.audit.events()
    }
}
