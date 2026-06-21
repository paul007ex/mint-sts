use super::dpop::token_type_for_sender;
use super::*;

pub(super) fn sign_token_response(
    state: HttpState,
    plan: IssuancePlan,
    dpop_binding: &Option<DpopBinding>,
) -> Result<(HeaderMap, Json<TokenResponse>, String), HttpError> {
    let jti = plan.payload.jti.clone();
    let access_token = state
        .signer
        .sign_claims(&plan.payload)
        .map_err(|_| HttpError::server_error("internal error"))?;
    state.metrics.record_signing(&plan.signing_decision);

    Ok((
        token_headers(),
        Json(TokenResponse {
            access_token,
            issued_token_type: ACCESS_TOKEN_TYPE.to_string(),
            token_type: token_type_for_sender(dpop_binding).to_string(),
            expires_in: plan.expires_in,
            scope: plan.scope,
            signing_alg_selected: plan.signing_decision.alg,
            pqc_fallback: plan.signing_decision.pqc_fallback,
            pqc_fallback_reason: plan.signing_decision.pqc_fallback_reason.map(ToString::to_string),
        }),
        jti,
    ))
}
