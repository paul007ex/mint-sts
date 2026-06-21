use super::*;

pub(super) fn apply_common_gates(
    state: &HttpState,
    exchange: &VerifiedExchange,
    acting_party: &AssertionClaims,
    mode: EffectiveExchangeMode,
) -> Result<(), HttpError> {
    if mode == EffectiveExchangeMode::Delegation {
        validate_actor_identity(state, acting_party)?;
        validate_target_actor_binding(state, exchange, acting_party)?;
    }
    validate_target_client_binding(state, exchange, acting_party, mode)?;
    gate_may_act(&exchange.subject_claims, acting_party)?;
    Ok(())
}

fn validate_actor_identity(
    state: &HttpState,
    actor_claims: &AssertionClaims,
) -> Result<(), HttpError> {
    if !state.config.actor_ids.contains(&actor_claims.sub) {
        return Err(HttpError::invalid_request(format!(
            "actor identity {:?} not permitted",
            actor_claims.sub
        )));
    }
    if actor_claims.iss == actor_claims.sub {
        return Ok(());
    }
    let Some(trusted) = state.config.trusted_actor_issuers.get(&actor_claims.iss) else {
        return Err(HttpError::invalid_request("actor_token iss and sub must match"));
    };
    if !trusted.allowed_actor_subjects.contains(&actor_claims.sub) {
        return Err(HttpError::invalid_request(
            "actor identity not permitted for trusted actor issuer",
        ));
    }
    Ok(())
}

fn validate_target_actor_binding(
    state: &HttpState,
    exchange: &VerifiedExchange,
    actor_claims: &AssertionClaims,
) -> Result<(), HttpError> {
    let Some(policy) = state.config.target_policy.get(&exchange.target) else {
        return Err(HttpError::invalid_target("requested target is unknown or not permitted"));
    };
    if !policy.allowed_actors.is_empty() && !policy.allowed_actors.contains(&actor_claims.sub) {
        return Err(HttpError::invalid_target(format!(
            "actor {:?} is not authorized for target {:?}",
            actor_claims.sub, exchange.target
        )));
    }
    Ok(())
}

fn validate_target_client_binding(
    state: &HttpState,
    exchange: &VerifiedExchange,
    acting_party: &AssertionClaims,
    mode: EffectiveExchangeMode,
) -> Result<(), HttpError> {
    let Some(policy) = state.config.target_policy.get(&exchange.target) else {
        return Err(HttpError::invalid_target("requested target is unknown or not permitted"));
    };
    let client_sub = match mode {
        EffectiveExchangeMode::Delegation => {
            exchange.client_claims.as_ref().map(|claims| &claims.sub)
        }
        EffectiveExchangeMode::Impersonation => Some(&acting_party.sub),
    };
    if let Some(client_sub) = client_sub
        && !policy.allowed_clients.is_empty()
        && !policy.allowed_clients.contains(client_sub)
    {
        return Err(HttpError::invalid_target(format!(
            "client {:?} is not authorized for target {:?}",
            client_sub, exchange.target
        )));
    }
    Ok(())
}

fn gate_may_act(
    subject_claims: &SubjectTokenClaims,
    actor_claims: &AssertionClaims,
) -> Result<(), HttpError> {
    let Some(may_act) = &subject_claims.may_act else {
        return Ok(());
    };
    let Some(may_act) = may_act.as_object() else {
        return Err(HttpError::invalid_request("may_act must be a JSON object"));
    };
    if may_act.is_empty() {
        return Err(HttpError::invalid_request("may_act present but empty: no actor authorized"));
    }
    if may_act.get("sub").and_then(|value| value.as_str()) != Some(actor_claims.sub.as_str()) {
        return Err(HttpError::invalid_request("may_act does not authorize this actor"));
    }
    if let Some(want_iss) = may_act.get("iss")
        && want_iss.as_str() != Some(actor_claims.iss.as_str())
    {
        return Err(HttpError::invalid_request("may_act issuer does not match this actor"));
    }
    Ok(())
}
