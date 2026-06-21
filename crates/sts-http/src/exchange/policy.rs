use super::*;

pub(crate) fn resolve_target_for_request(
    request: &ExchangeRequest,
    state: &HttpState,
) -> Result<String, HttpError> {
    sts_exchange::resolve_target_for_request(request, &state.config.target_policy)
        .map_err(HttpError::from)
}

pub(super) fn signing_decision_for_target(
    state: &HttpState,
    target: &str,
) -> Result<SigningDecision, HttpError> {
    sts_exchange::signing_decision_for_target(
        &state.config.target_policy,
        target,
        state.signer.alg(),
        state.config.pqc_preferred,
        &state.config.pqc_preferred_algs,
        state.config.allow_non_pqc,
    )
    .map_err(HttpError::from)
}

pub(super) fn resolve_scope_for_request(
    request: &ExchangeRequest,
    state: &HttpState,
    subject_claims: &SubjectTokenClaims,
    target: &str,
) -> Result<String, HttpError> {
    sts_exchange::resolve_scope_for_request(
        request,
        &state.config.target_policy,
        subject_claims.scope.as_deref(),
        subject_claims.scp.as_ref(),
        target,
        state.config.subject_scope_bound_required,
    )
    .map_err(HttpError::from)
}
