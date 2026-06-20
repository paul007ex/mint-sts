use super::*;

pub(super) fn apply_common_gates(
    state: &HttpState,
    exchange: &VerifiedExchange,
    acting_party: &AssertionClaims,
    mode: EffectiveExchangeMode,
) -> Result<(), HttpError> {
    if mode == EffectiveExchangeMode::Delegation {
        validate_actor_identity(state, acting_party)?;
    }
    gate_may_act(&exchange.subject_claims, acting_party)?;
    Ok(())
}

fn validate_actor_identity(
    state: &HttpState,
    actor_claims: &AssertionClaims,
) -> Result<(), HttpError> {
    if !state.config.actor_ids.contains(&actor_claims.sub) {
        return Err(HttpError::invalid_client(format!(
            "actor identity {:?} not permitted",
            actor_claims.sub
        )));
    }
    if actor_claims.iss != actor_claims.sub {
        return Err(HttpError::invalid_client("actor_token iss and sub must match"));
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
