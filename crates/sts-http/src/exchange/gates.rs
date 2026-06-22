use super::*;

pub(super) fn apply_common_gates(
    state: &HttpState,
    exchange: &VerifiedExchange,
    acting_party: &AssertionClaims,
    mode: EffectiveExchangeMode,
) -> Result<(), HttpError> {
    if mode == EffectiveExchangeMode::Delegation {
        validate_actor_identity(
            &state.config.actor_ids,
            &state.config.trusted_actor_issuers,
            &acting_party.iss,
            &acting_party.sub,
        )
        .map_err(HttpError::from)?;
        validate_target_actor_binding(
            &state.config.target_policy,
            &exchange.target,
            &acting_party.sub,
        )
        .map_err(HttpError::from)?;
    }
    let client_sub = match mode {
        EffectiveExchangeMode::Delegation => {
            exchange.client_claims.as_ref().map(|claims| claims.sub.as_str())
        }
        EffectiveExchangeMode::Impersonation => Some(acting_party.sub.as_str()),
    };
    validate_target_client_binding(&state.config.target_policy, &exchange.target, client_sub)
        .map_err(HttpError::from)?;
    validate_target_dpop_requirement(state, exchange)?;
    validate_may_act(
        exchange.subject_claims.may_act.as_ref(),
        &acting_party.iss,
        &acting_party.sub,
    )
    .map_err(HttpError::from)?;
    Ok(())
}

fn validate_target_dpop_requirement(
    state: &HttpState,
    exchange: &VerifiedExchange,
) -> Result<(), HttpError> {
    let Some(target) = state.config.target_policy.get(&exchange.target) else {
        return Ok(());
    };
    if target.require_dpop && exchange.dpop_binding.is_none() {
        return Err(HttpError::invalid_dpop_proof("DPoP proof required for target audience"));
    }
    Ok(())
}
