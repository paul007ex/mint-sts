use super::errors::map_replay_error;
use super::*;

pub(super) async fn record_replay_records(
    state: &HttpState,
    records: &[ReplayRecord],
    now: i64,
) -> Result<(), HttpError> {
    for record in records {
        state
            .replay
            .check_and_record(&record.key, record.expires_at, now)
            .await
            .map_err(map_replay_error)?;
    }
    Ok(())
}

pub(super) async fn introspection_response_for_token(
    state: &HttpState,
    token: &str,
    now: i64,
) -> serde_json::Value {
    let Some(claims) = verified_sts_access_token(state, token, now, true).await else {
        return serde_json::json!({"active": false});
    };
    let mut body = serde_json::Map::new();
    body.insert("active".to_string(), serde_json::Value::Bool(true));
    body.insert("iss".to_string(), claims.iss.into());
    body.insert("sub".to_string(), claims.sub.into());
    body.insert("aud".to_string(), claims.aud.into());
    body.insert("scope".to_string(), claims.scope.into());
    body.insert("exp".to_string(), claims.exp.into());
    body.insert("iat".to_string(), claims.iat.into());
    body.insert("client_id".to_string(), claims.client_id.into());
    if let Some(act) = claims.act
        && let Ok(value) = serde_json::to_value(act)
    {
        body.insert("act".to_string(), value);
    }
    if let Some(jkt) = claims.cnf_jkt {
        body.insert("cnf".to_string(), serde_json::json!({"jkt": jkt}));
    }
    serde_json::Value::Object(body)
}

/// RFC 7662 active-state checks for STS-issued self-contained access tokens.
pub(super) async fn verified_sts_access_token(
    state: &HttpState,
    token: &str,
    now: i64,
    check_revocation: bool,
) -> Option<sts_core::MintedClaims> {
    let verified = verify_claims_against_jwks_with_header::<sts_core::MintedClaims>(
        token,
        &state.published_jwks,
    )
    .ok()?;
    if verified.typ.as_deref() != Some("at+jwt") {
        return None;
    }
    let claims = verified.claims;
    if claims.iss != state.config.our_issuer {
        return None;
    }
    if !state.config.target_policy.targets.contains_key(&claims.aud) {
        return None;
    }
    if claims.sub.trim().is_empty()
        || claims.client_id.trim().is_empty()
        || claims.scope.trim().is_empty()
    {
        return None;
    }
    if claims.exp <= now || claims.iat > now + state.config.clock_skew_leeway {
        return None;
    }
    if check_revocation && state.revocations.is_revoked_or_unavailable(token, now).await {
        return None;
    }
    Some(claims)
}
