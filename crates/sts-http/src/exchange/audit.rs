use crate::state::ExchangeAuditEvent;

#[derive(Debug, Default)]
pub(super) struct ExchangeAuditContext {
    pub(super) mode: &'static str,
    pub(super) subject_sub: Option<String>,
    pub(super) actor_sub: Option<String>,
    pub(super) client_id: Option<String>,
    pub(super) target: Option<String>,
    pub(super) scope: Option<String>,
    pub(super) jti_sha256_prefix: Option<String>,
}

impl ExchangeAuditContext {
    pub(super) fn to_event(
        &self,
        decision: &'static str,
        reason: String,
        timestamp: i64,
    ) -> ExchangeAuditEvent {
        ExchangeAuditEvent {
            timestamp,
            mode: self.mode,
            decision,
            reason,
            subject_sub: self.subject_sub.clone(),
            actor_sub: self.actor_sub.clone(),
            client_id: self.client_id.clone(),
            target: self.target.clone(),
            scope: self.scope.clone(),
            jti_sha256_prefix: self.jti_sha256_prefix.clone(),
        }
    }
}
