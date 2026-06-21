use super::client_auth::{authenticate_online_client, record_client_assertion_replay};
use super::token_lifecycle::{introspection_response_for_token, verified_sts_access_token};
use super::*;

pub(crate) async fn introspect(
    headers: HeaderMap,
    State(state): State<HttpState>,
    body: Bytes,
) -> Result<(HeaderMap, Json<serde_json::Value>), HttpError> {
    let form = parse_online_token_form(&headers, &body)?;
    let token = required_online_token(&form, state.config.max_token_len)?.to_string();
    let endpoint = state.introspection_endpoint();
    let claims = authenticate_online_client(&state, &form, &endpoint)?;
    record_client_assertion_replay(&state, &claims, unix_now()).await?;

    let response = introspection_response_for_token(&state, &token, unix_now()).await;
    Ok((token_headers(), Json(response)))
}

pub(crate) async fn revoke(
    headers: HeaderMap,
    State(state): State<HttpState>,
    body: Bytes,
) -> Result<Response, HttpError> {
    let form = parse_online_token_form(&headers, &body)?;
    let token = required_online_token(&form, state.config.max_token_len)?.to_string();
    let endpoint = state.revocation_endpoint();
    let claims = authenticate_online_client(&state, &form, &endpoint)?;
    record_client_assertion_replay(&state, &claims, unix_now()).await?;

    if let Some(token_claims) = verified_sts_access_token(&state, &token, unix_now(), false).await {
        // RFC 7009 §2.1: refuse cross-client revocation of active tokens.
        if token_claims.client_id != claims.sub {
            return Err(HttpError::invalid_client(
                "token was not issued to the authenticated client",
            ));
        }
        state
            .revocations
            .revoke(&token, token_claims.exp, unix_now(), state.config.max_seen_jti)
            .await?;
    }
    Ok((StatusCode::OK, token_headers()).into_response())
}
