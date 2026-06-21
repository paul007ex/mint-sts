use crate::ExchangeError;
use std::collections::{BTreeMap, BTreeSet};
use sts_config::{ImpersonationPolicy, TargetPolicy, TrustedActorIssuer};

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

pub fn validate_actor_identity(
    actor_ids: &BTreeSet<String>,
    trusted_actor_issuers: &BTreeMap<String, TrustedActorIssuer>,
    actor_iss: &str,
    actor_sub: &str,
) -> Result<(), ExchangeError> {
    if !actor_ids.contains(actor_sub) {
        return Err(ExchangeError::invalid_request(format!(
            "actor identity {actor_sub:?} not permitted",
        )));
    }
    if actor_iss == actor_sub {
        return Ok(());
    }
    let Some(trusted) = trusted_actor_issuers.get(actor_iss) else {
        return Err(ExchangeError::invalid_request("actor_token iss and sub must match"));
    };
    if !trusted.allowed_actor_subjects.contains(actor_sub) {
        return Err(ExchangeError::invalid_request(
            "actor identity not permitted for trusted actor issuer",
        ));
    }
    Ok(())
}

pub fn validate_target_actor_binding(
    target_policy: &TargetPolicy,
    target: &str,
    actor_sub: &str,
) -> Result<(), ExchangeError> {
    let Some(policy) = target_policy.get(target) else {
        return Err(ExchangeError::invalid_target("requested target is unknown or not permitted"));
    };
    if !policy.allowed_actors.is_empty() && !policy.allowed_actors.contains(actor_sub) {
        return Err(ExchangeError::invalid_target(format!(
            "actor {actor_sub:?} is not authorized for target {target:?}",
        )));
    }
    Ok(())
}

pub fn validate_target_client_binding(
    target_policy: &TargetPolicy,
    target: &str,
    client_sub: Option<&str>,
) -> Result<(), ExchangeError> {
    let Some(policy) = target_policy.get(target) else {
        return Err(ExchangeError::invalid_target("requested target is unknown or not permitted"));
    };
    if let Some(client_sub) = client_sub
        && !policy.allowed_clients.is_empty()
        && !policy.allowed_clients.contains(client_sub)
    {
        return Err(ExchangeError::invalid_target(format!(
            "client {client_sub:?} is not authorized for target {target:?}",
        )));
    }
    Ok(())
}

pub fn validate_may_act(
    may_act: Option<&serde_json::Value>,
    actor_iss: &str,
    actor_sub: &str,
) -> Result<(), ExchangeError> {
    let Some(may_act) = may_act else {
        return Ok(());
    };
    let Some(may_act) = may_act.as_object() else {
        return Err(ExchangeError::invalid_request("may_act must be a JSON object"));
    };
    if may_act.is_empty() {
        return Err(ExchangeError::invalid_request(
            "may_act present but empty: no actor authorized",
        ));
    }
    if may_act.get("sub").and_then(|value| value.as_str()) != Some(actor_sub) {
        return Err(ExchangeError::invalid_request("may_act does not authorize this actor"));
    }
    if let Some(want_iss) = may_act.get("iss")
        && want_iss.as_str() != Some(actor_iss)
    {
        return Err(ExchangeError::invalid_request("may_act issuer does not match this actor"));
    }
    Ok(())
}
