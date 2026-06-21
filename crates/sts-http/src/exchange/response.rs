use super::dpop::token_type_for_sender;
use super::*;
use sts_core::MintedClaims;

pub(super) fn sign_token_response(
    state: HttpState,
    payload: &MintedClaims,
    scope: String,
    dpop_binding: &Option<DpopBinding>,
    signing_decision: SigningDecision,
    expires_in: i64,
) -> Result<(HeaderMap, Json<TokenResponse>, String), HttpError> {
    let jti = payload.jti.clone();
    let access_token =
        state.signer.sign_claims(payload).map_err(|_| HttpError::server_error("internal error"))?;
    state.metrics.record_signing(&signing_decision);

    Ok((
        token_headers(),
        Json(TokenResponse {
            access_token,
            issued_token_type: ACCESS_TOKEN_TYPE.to_string(),
            token_type: token_type_for_sender(dpop_binding).to_string(),
            expires_in,
            scope,
            signing_alg_selected: signing_decision.alg,
            pqc_fallback: signing_decision.pqc_fallback,
            pqc_fallback_reason: signing_decision.pqc_fallback_reason.map(ToString::to_string),
        }),
        jti,
    ))
}
