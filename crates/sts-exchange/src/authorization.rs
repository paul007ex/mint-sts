use crate::ExchangeError;
use sts_config::ImpersonationPolicy;

pub fn validate_impersonation_policy(
    policy: &ImpersonationPolicy,
    client_sub: &str,
    target: &str,
    subject_sub: &str,
) -> Result<(), ExchangeError> {
    let Some(policy_entry) = policy.clients.get(client_sub) else {
        return Err(ExchangeError::invalid_request(format!(
            "impersonation not authorized for client {client_sub:?}",
        )));
    };
    if !policy_entry.targets.allows(target) {
        return Err(ExchangeError::invalid_target(format!(
            "impersonation to {target:?} not authorized for client {client_sub:?}",
        )));
    }
    if !policy_entry.subjects.allows(subject_sub) {
        return Err(ExchangeError::invalid_request(format!(
            "impersonation of subject {subject_sub:?} not authorized for client {client_sub:?}",
        )));
    }
    Ok(())
}
