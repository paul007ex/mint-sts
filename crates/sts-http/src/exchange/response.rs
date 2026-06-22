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
    let token_type = token_type_for_sender(dpop_binding);

    Ok((token_headers(), Json(token_exchange_response(access_token, token_type, plan)), jti))
}
