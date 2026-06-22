use super::*;

pub(super) fn authenticate_online_client(
    state: &HttpState,
    form: &OnlineTokenForm,
    endpoint: &str,
) -> Result<AssertionClaims, HttpError> {
    let request = ExchangeRequest {
        client_id: form.client_id.clone(),
        client_assertion: form.client_assertion.clone(),
        client_assertion_type: form.client_assertion_type.clone(),
        ..ExchangeRequest::default()
    };
    let has_client_auth = request.client_assertion.is_some()
        || request.client_assertion_type.is_some()
        || request.client_id.is_some();
    if !has_client_auth {
        return Err(HttpError::invalid_client_auth_failed("client_assertion required"));
    }
    for (field, value) in [
        ("client_assertion", request.client_assertion.as_ref()),
        ("client_assertion_type", request.client_assertion_type.as_ref()),
        ("client_id", request.client_id.as_ref()),
    ] {
        if value.is_some_and(|value| value.trim().is_empty()) {
            return Err(HttpError::invalid_client_auth_failed(format!(
                "{field} present but empty"
            )));
        }
    }
    validate_client_assertion_type(&request)?;
    let assertion = request
        .client_assertion
        .as_deref()
        .ok_or_else(|| HttpError::invalid_client_auth_failed("client_assertion required"))?;
    let audiences = assertion_audience_candidates(&state.config.our_issuer, endpoint);
    let key_binding_registry = key_binding_registry(state);
    let claims = verify_assertion_with_allowed_algs(
        assertion,
        &state.client_jwks,
        &state.config.inbound_assertion_algs,
        AssertionVerificationOptions {
            expected_issuer: &state.config.our_issuer,
            expected_audiences: &audiences,
            clock_skew_leeway: state.config.clock_skew_leeway,
            max_ttl: state.config.assertion_max_ttl,
            binding_subject_token: None,
            require_subject_binding: false,
            key_binding_registry: Some(&key_binding_registry),
            issuer_policy: AssertionIssuerPolicy::SelfIssued,
        },
    )
    .map_err(|err| HttpError::invalid_client_auth_failed(err.message))?;
    if !state.config.client_ids.contains(&claims.sub) {
        return Err(HttpError::invalid_client_auth_failed(format!(
            "client {:?} not permitted",
            claims.sub
        )));
    }
    if let Some(client_id) = request.client_id.as_deref()
        && client_id != claims.sub
    {
        return Err(HttpError::invalid_client_auth_failed(
            "client_id does not match the authenticated client_assertion",
        ));
    }
    client_assertion_jti(&claims)?;
    Ok(claims)
}

/// Validate RFC 7523 private_key_jwt when any client-auth parameter is present.
///
/// This is intentionally stateless. Replay recording happens only after subject,
/// target, scope, actor/impersonation, and signing preconditions all pass.
pub(super) fn authenticate_client_if_present(
    state: &HttpState,
    request: &ExchangeRequest,
    mode: EffectiveExchangeMode,
) -> Result<Option<AssertionClaims>, HttpError> {
    let has_client_auth = request.client_assertion.is_some()
        || request.client_assertion_type.is_some()
        || request.client_id.is_some();

    if mode == EffectiveExchangeMode::Impersonation {
        if request.actor_token.is_some() {
            return Err(HttpError::invalid_client_auth_failed(
                "impersonation requires client_assertion, not actor_token",
            ));
        }
        if !has_client_auth {
            return Err(HttpError::invalid_client_auth_failed(
                "impersonation requires client_assertion",
            ));
        }
    }

    if matches!(state.config.client_auth_policy, ClientAuthPolicy::PrivateKeyJwtRequired)
        && !has_client_auth
    {
        return Err(HttpError::invalid_client_auth_failed(
            "client_assertion required by CLIENT_AUTH_POLICY",
        ));
    }
    if !has_client_auth {
        return Ok(None);
    }

    for (field, value) in [
        ("client_assertion", request.client_assertion.as_ref()),
        ("client_assertion_type", request.client_assertion_type.as_ref()),
        ("client_id", request.client_id.as_ref()),
    ] {
        if value.is_some_and(|value| value.trim().is_empty()) {
            return Err(HttpError::invalid_client_auth_failed(format!(
                "{field} present but empty"
            )));
        }
    }

    validate_client_assertion_type(request)?;
    let assertion = request
        .client_assertion
        .as_deref()
        .ok_or_else(|| HttpError::invalid_client_auth_failed("client_assertion required"))?;
    let audiences =
        assertion_audience_candidates(&state.config.our_issuer, &state.token_endpoint());
    let key_binding_registry = key_binding_registry(state);
    let claims = verify_assertion_with_allowed_algs(
        assertion,
        &state.client_jwks,
        &state.config.inbound_assertion_algs,
        AssertionVerificationOptions {
            expected_issuer: &state.config.our_issuer,
            expected_audiences: &audiences,
            clock_skew_leeway: state.config.clock_skew_leeway,
            max_ttl: state.config.assertion_max_ttl,
            binding_subject_token: None,
            require_subject_binding: false,
            key_binding_registry: Some(&key_binding_registry),
            issuer_policy: AssertionIssuerPolicy::SelfIssued,
        },
    )
    .map_err(|err| HttpError::invalid_client_auth_failed(err.message))?;

    if !state.config.client_ids.contains(&claims.sub) {
        return Err(HttpError::invalid_client_auth_failed(format!(
            "client {:?} not permitted",
            claims.sub
        )));
    }
    if let Some(client_id) = request.client_id.as_deref()
        && client_id != claims.sub
    {
        return Err(HttpError::invalid_client_auth_failed(
            "client_id does not match the authenticated client_assertion",
        ));
    }
    client_assertion_jti(&claims)?;
    if mode == EffectiveExchangeMode::Delegation && request.actor_token.is_none() {
        return Err(HttpError::invalid_request("actor_token required for delegation"));
    }
    Ok(Some(claims))
}

pub(super) fn key_binding_registry(state: &HttpState) -> BTreeSet<String> {
    let mut identities = state.config.actor_ids.clone();
    identities.extend(state.config.client_ids.iter().cloned());
    identities
}

pub(super) async fn record_client_assertion_replay(
    state: &HttpState,
    claims: &AssertionClaims,
    now: i64,
) -> Result<(), HttpError> {
    let jti = client_assertion_jti(claims)?;
    state
        .replay
        .check_and_record(&client_assertion_replay_key(&claims.sub, jti), claims.exp, now)
        .await
        .map_err(map_client_assertion_replay_error)
}

fn client_assertion_jti(claims: &AssertionClaims) -> Result<&str, HttpError> {
    claims.jti.as_deref().map(str::trim).filter(|value| !value.is_empty()).ok_or_else(|| {
        HttpError::invalid_client_auth_failed("client_assertion jti must be a non-empty string")
    })
}

fn validate_client_assertion_type(request: &ExchangeRequest) -> Result<(), HttpError> {
    if request.client_assertion_type.as_deref() != Some(CLIENT_ASSERTION_TYPE) {
        return Err(HttpError::invalid_client_auth_failed(format!(
            "client_assertion_type must be {CLIENT_ASSERTION_TYPE}"
        )));
    }
    Ok(())
}

fn map_client_assertion_replay_error(err: sts_replay::ReplayError) -> HttpError {
    match err.kind {
        ReplayErrorKind::InvalidRequest => HttpError::invalid_client_auth_failed(err.message),
        ReplayErrorKind::ReplayDetected => {
            HttpError::invalid_client_auth_failed("client_assertion replay detected")
        }
        ReplayErrorKind::StoreFull => HttpError::service_unavailable(err.message),
    }
}
