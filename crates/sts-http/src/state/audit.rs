use super::*;
use serde::Serialize;
use std::sync::{Arc, Mutex};
use tracing::info;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ExchangeAuditEvent {
    pub(crate) timestamp: i64,
    pub(crate) mode: &'static str,
    pub(crate) decision: &'static str,
    pub(crate) reason: String,
    pub(crate) subject_sub_sha256_prefix: Option<String>,
    pub(crate) actor_sub_sha256_prefix: Option<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) target: Option<String>,
    pub(crate) scope: Option<String>,
    pub(crate) jti_sha256_prefix: Option<String>,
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
    pub(crate) fn new(enabled: bool) -> Self {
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

    #[cfg(test)]
    pub(crate) fn chain_sequence(&self) -> Option<u64> {
        self.chain
            .as_ref()
            .and_then(|chain| chain.lock().ok().map(|chain_state| chain_state.sequence))
    }

    #[cfg(test)]
    pub(crate) fn chain_previous_hash(&self) -> Option<String> {
        match self.chain.as_ref() {
            Some(chain) => {
                chain.lock().ok().and_then(|chain_state| chain_state.previous_hash.clone())
            }
            None => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn chain_event_count(&self) -> u64 {
        self.chain
            .as_ref()
            .and_then(|chain| chain.lock().ok().map(|chain_state| chain_state.event_count))
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn events(&self) -> Vec<ExchangeAuditEvent> {
        self.records.lock().map_or_else(|_| Vec::new(), |records| records.clone())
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
    let subject_sub_sha256_prefix =
        event.subject_sub_sha256_prefix.as_deref().unwrap_or("<unknown>");
    let actor_sub_sha256_prefix = event.actor_sub_sha256_prefix.as_deref().unwrap_or("<unknown>");
    let client_id = event.client_id.as_deref().unwrap_or("<unknown>");
    let target = event.target.as_deref().unwrap_or("<unknown>");
    let scope = event.scope.as_deref().unwrap_or("<none>");
    let jti_sha256_prefix = event.jti_sha256_prefix.as_deref().unwrap_or("<none>");
    let previous_hash = previous_hash.unwrap_or("<none>");
    let chain_hash = chain_hash.unwrap_or("<none>");

    if let Some(sequence) = sequence {
        info!(
            target: "mint-sts-audit",
            event_class = "exchange",
            decision = decision,
            mode = mode,
            reason = reason,
            subject_sub_sha256_prefix = subject_sub_sha256_prefix,
            actor_sub_sha256_prefix = actor_sub_sha256_prefix,
            client_id = client_id,
            target = target,
            scope = scope,
            jti_sha256_prefix = jti_sha256_prefix,
            timestamp = event.timestamp,
            audit_sequence = sequence,
            audit_chain_prev_hash = previous_hash,
            audit_chain_hash = chain_hash,
        );
        return;
    }

    info!(
        target: "mint-sts-audit",
        event_class = "exchange",
        decision = decision,
        mode = mode,
        reason = reason,
        subject_sub_sha256_prefix = subject_sub_sha256_prefix,
        actor_sub_sha256_prefix = actor_sub_sha256_prefix,
        client_id = client_id,
        target = target,
        scope = scope,
        jti_sha256_prefix = jti_sha256_prefix,
        timestamp = event.timestamp,
    );
}
