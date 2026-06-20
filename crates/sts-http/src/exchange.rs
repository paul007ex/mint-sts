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
    record_client_assertion_replay(&state, &claims, unix_now())?;

    let response = introspection_response_for_token(&state, &token, unix_now());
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
    record_client_assertion_replay(&state, &claims, unix_now())?;

    if let Some(token_claims) = verified_sts_access_token(&state, &token, unix_now(), false) {
        // #57: RFC 7009 §2.1 — the AS "verifies whether the token was issued to
        // the client making the revocation request. If this validation fails, the
        // request is refused." Without this, any authenticated client can revoke
        // another client's token. The authenticated client is `claims.sub`; the
        // token's owning client is `token_claims.client_id`.
        if token_claims.client_id != claims.sub {
            return Err(HttpError::invalid_client(
                "token was not issued to the authenticated client",
            ));
        }
        state.revocations.revoke(
            &token,
            token_claims.exp,
            unix_now(),
            state.config.max_seen_jti,
        )?;
    }
    Ok((StatusCode::OK, token_headers()).into_response())
}

pub(crate) async fn token(
    headers: HeaderMap,
    State(state): State<HttpState>,
    body: Bytes,
) -> Result<(HeaderMap, Json<TokenResponse>), HttpError> {
    let metrics = state.metrics.clone();
    let result = token_inner(headers, state, body).await;
    metrics.record_exchange(&result);
    result
}

async fn token_inner(
    headers: HeaderMap,
    state: HttpState,
    body: Bytes,
) -> Result<(HeaderMap, Json<TokenResponse>), HttpError> {
    let form = parse_token_form(&headers, &body)?;
    let empty_actor_token_supplied = form.empty_actor_token_supplied;
    let request = form.into_exchange_request();
    validate_request_params(&request, state.config.max_token_len)?;
    let mode = effective_exchange_mode(&state.config, &request, empty_actor_token_supplied);
    let client_claims = authenticate_client_if_present(&state, &request, mode)?;
    let dpop_binding = validate_dpop_header(&headers, &state, unix_now())?;

    let expected_subject_audiences =
        state.config.expected_subject_aud.iter().cloned().collect::<Vec<_>>();
    let subject_claims = verify_subject_token(
        &request.subject_token,
        &state.subject_jwks,
        &state.config.idp_issuer,
        &expected_subject_audiences,
        &state.config.subject_token_signing_algs,
        state.config.clock_skew_leeway,
    )
    .map_err(|err| map_subject_verify_error(&err))?;

    let target = resolve_target_for_request(&request, &state)?;
    let scope = resolve_scope_for_request(&request, &state, &subject_claims, &target)?;
    let subject_sub = subject_claims
        .sub
        .clone()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| HttpError::invalid_grant("subject token missing sub"))?;
    let exchange = VerifiedExchange {
        subject_claims,
        subject_sub,
        target,
        scope,
        client_claims,
        dpop_binding,
    };

    match mode {
        EffectiveExchangeMode::Delegation => exchange_delegation(state, request, exchange),
        EffectiveExchangeMode::Impersonation => exchange_impersonation(state, request, exchange),
    }
}

/// Choose the `client_id` claim for a minted delegation token (#179).
///
/// RFC 8693 §4.3 / RFC 9068 §2.2: the minted `client_id` carries "the client
/// identifier of the OAuth 2.0 client that requested the token". When a
/// `client_assertion` authenticated a client, that client's subject is the
/// requesting client and MUST be used; otherwise (delegation with only an
/// actor_token and no separate client authentication) the actor is the closest
/// available requesting identity and is used as the fallback. The actor is
/// preserved independently in the `act.sub` claim in both cases.
pub(crate) fn delegation_client_id(
    authenticated_client_sub: Option<&str>,
    actor_sub: &str,
) -> String {
    authenticated_client_sub.unwrap_or(actor_sub).to_string()
}

fn exchange_delegation(
    state: HttpState,
    request: ExchangeRequest,
    exchange: VerifiedExchange,
) -> Result<(HeaderMap, Json<TokenResponse>), HttpError> {
    let client_authenticated = exchange.client_claims.is_some();
    let actor_token = request.actor_token.as_deref().ok_or_else(|| {
        if client_authenticated {
            HttpError::invalid_request("actor_token required for delegation")
        } else {
            HttpError::invalid_client(
                "no client authentication: send a client_assertion or an actor_token",
            )
        }
    })?;
    let actor_claims = verify_actor_token(&state, actor_token, &request.subject_token)?;
    apply_common_gates(&state, &exchange, &actor_claims, EffectiveExchangeMode::Delegation)?;
    let signing_decision = signing_decision_for_target(&state, &exchange.target)?;

    let now = unix_now();
    let prior_act = exchange.subject_claims.act.as_ref().map(act_claim_from_value).transpose()?;
    let act = build_act(actor_claims.sub.clone(), prior_act);
    let actor_jti =
        actor_claims.jti.as_deref().filter(|value| !value.trim().is_empty()).ok_or_else(|| {
            HttpError::invalid_client("actor_token jti must be a non-empty string")
        })?;
    state
        .replay
        .check_and_record(&format!("act:{}:{actor_jti}", actor_claims.sub), actor_claims.exp, now)
        .map_err(map_replay_error)?;
    if let Some(client_claims) = &exchange.client_claims {
        record_client_assertion_replay(&state, client_claims, now)?;
    }
    if let Some(binding) = &exchange.dpop_binding {
        record_dpop_replay(&state, binding, now)?;
    }

    let exp = [now + state.config.scoped_token_ttl, exchange.subject_claims.exp, actor_claims.exp]
        .into_iter()
        .min()
        .unwrap_or(now + state.config.scoped_token_ttl);
    // #179: the minted `client_id` must name the OAuth client that requested the
    // token (see delegation_client_id). The actor is always preserved in `act.sub`.
    let minted_client_id = delegation_client_id(
        exchange.client_claims.as_ref().map(|claims| claims.sub.as_str()),
        &actor_claims.sub,
    );
    let mut payload = build_scoped_payload(
        state.config.our_issuer.clone(),
        exchange.subject_sub,
        exchange.target,
        exchange.scope.clone(),
        now,
        exp,
        new_jti(),
        minted_client_id,
        Some(act),
        exchange.dpop_binding.as_ref().map(|binding| binding.jkt.clone()),
    );
    payload.auth_time = exchange.subject_claims.auth_time;
    payload.acr = exchange.subject_claims.acr.clone();
    payload.amr = exchange.subject_claims.amr.clone().unwrap_or_default();

    let access_token = state
        .signer
        .sign_claims(&payload)
        .map_err(|_| HttpError::server_error("internal error"))?;
    state.metrics.record_signing(&signing_decision);

    Ok((
        token_headers(),
        Json(TokenResponse {
            access_token,
            issued_token_type: ACCESS_TOKEN_TYPE.to_string(),
            token_type: token_type_for_sender(&exchange.dpop_binding).to_string(),
            expires_in: (exp - now).max(0),
            scope: exchange.scope,
            signing_alg_selected: signing_decision.alg,
            pqc_fallback: signing_decision.pqc_fallback,
            pqc_fallback_reason: signing_decision.pqc_fallback_reason.map(ToString::to_string),
        }),
    ))
}

fn exchange_impersonation(
    state: HttpState,
    request: ExchangeRequest,
    exchange: VerifiedExchange,
) -> Result<(HeaderMap, Json<TokenResponse>), HttpError> {
    if request.actor_token.is_some() {
        return Err(HttpError::invalid_client(
            "impersonation requires client_assertion, not actor_token",
        ));
    }
    let client_claims = exchange
        .client_claims
        .as_ref()
        .ok_or_else(|| HttpError::invalid_client("impersonation requires client_assertion"))?;
    let Some(policy_entry) = state.config.impersonation_policy.clients.get(&client_claims.sub)
    else {
        return Err(HttpError::invalid_request(format!(
            "impersonation not authorized for client {:?}",
            client_claims.sub
        )));
    };
    if !policy_entry.targets.allows(&exchange.target) {
        return Err(HttpError::invalid_target(format!(
            "impersonation to {:?} not authorized for client {:?}",
            exchange.target, client_claims.sub
        )));
    }
    if !policy_entry.subjects.allows(&exchange.subject_sub) {
        return Err(HttpError::invalid_request(format!(
            "impersonation of subject {:?} not authorized for client {:?}",
            exchange.subject_sub, client_claims.sub
        )));
    }
    apply_common_gates(&state, &exchange, client_claims, EffectiveExchangeMode::Impersonation)?;
    let signing_decision = signing_decision_for_target(&state, &exchange.target)?;

    let now = unix_now();
    record_client_assertion_replay(&state, client_claims, now)?;
    if let Some(binding) = &exchange.dpop_binding {
        record_dpop_replay(&state, binding, now)?;
    }
    let exp = [now + state.config.scoped_token_ttl, exchange.subject_claims.exp, client_claims.exp]
        .into_iter()
        .min()
        .unwrap_or(now + state.config.scoped_token_ttl);
    let mut payload = build_scoped_payload(
        state.config.our_issuer.clone(),
        exchange.subject_sub,
        exchange.target,
        exchange.scope.clone(),
        now,
        exp,
        new_jti(),
        client_claims.sub.clone(),
        None,
        exchange.dpop_binding.as_ref().map(|binding| binding.jkt.clone()),
    );
    payload.auth_time = exchange.subject_claims.auth_time;
    payload.acr = exchange.subject_claims.acr.clone();
    payload.amr = exchange.subject_claims.amr.clone().unwrap_or_default();

    let access_token = state
        .signer
        .sign_claims(&payload)
        .map_err(|_| HttpError::server_error("internal error"))?;
    state.metrics.record_signing(&signing_decision);

    Ok((
        token_headers(),
        Json(TokenResponse {
            access_token,
            issued_token_type: ACCESS_TOKEN_TYPE.to_string(),
            token_type: token_type_for_sender(&exchange.dpop_binding).to_string(),
            expires_in: (exp - now).max(0),
            scope: exchange.scope,
            signing_alg_selected: signing_decision.alg,
            pqc_fallback: signing_decision.pqc_fallback,
            pqc_fallback_reason: signing_decision.pqc_fallback_reason.map(ToString::to_string),
        }),
    ))
}

fn validate_dpop_header(
    headers: &HeaderMap,
    state: &HttpState,
    now: i64,
) -> Result<Option<DpopBinding>, HttpError> {
    let mut proofs = headers.get_all(&DPOP_HEADER).iter();
    let Some(proof) = proofs.next() else {
        return Ok(None);
    };
    if proofs.next().is_some() {
        return Err(HttpError::invalid_dpop_proof("multiple DPoP header fields are not allowed"));
    }
    let proof = proof
        .to_str()
        .map_err(|_| HttpError::invalid_dpop_proof("DPoP proof missing or not a string"))?;
    validate_dpop_proof(DpopProofRequest {
        proof,
        htm: "POST",
        htu: &state.token_endpoint(),
        now,
        clock_skew_leeway: state.config.clock_skew_leeway,
    })
    .map(Some)
    .map_err(map_dpop_error)
}

fn record_dpop_replay(state: &HttpState, binding: &DpopBinding, now: i64) -> Result<(), HttpError> {
    state
        .replay
        .check_and_record(
            &dpop_replay_key(&binding.jkt, &binding.jti),
            binding.replay_expires_at,
            now,
        )
        .map_err(map_dpop_replay_error)
}

fn token_type_for_sender(binding: &Option<DpopBinding>) -> &'static str {
    if binding.is_some() { "DPoP" } else { "Bearer" }
}

fn authenticate_online_client(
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
        return Err(HttpError::invalid_client("client_assertion required"));
    }
    for (field, value) in [
        ("client_assertion", request.client_assertion.as_ref()),
        ("client_assertion_type", request.client_assertion_type.as_ref()),
        ("client_id", request.client_id.as_ref()),
    ] {
        if value.is_some_and(|value| value.trim().is_empty()) {
            return Err(HttpError::invalid_client(format!("{field} present but empty")));
        }
    }
    validate_client_assertion_type(&request)?;
    let assertion = request
        .client_assertion
        .as_deref()
        .ok_or_else(|| HttpError::invalid_client("client_assertion required"))?;
    let endpoint = endpoint.to_string();
    let audiences = vec![state.config.our_issuer.clone(), endpoint];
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
        },
    )
    .map_err(|err| HttpError::invalid_client(err.message))?;
    if !state.config.client_ids.contains(&claims.sub) {
        return Err(HttpError::invalid_client(format!("client {:?} not permitted", claims.sub)));
    }
    if let Some(client_id) = request.client_id.as_deref()
        && client_id != claims.sub
    {
        return Err(HttpError::invalid_client(
            "client_id does not match the authenticated client_assertion",
        ));
    }
    client_assertion_jti(&claims)?;
    Ok(claims)
}

fn introspection_response_for_token(state: &HttpState, token: &str, now: i64) -> serde_json::Value {
    let Some(claims) = verified_sts_access_token(state, token, now, true) else {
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
fn verified_sts_access_token(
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
    if check_revocation && state.revocations.is_revoked_or_unavailable(token, now) {
        return None;
    }
    Some(claims)
}

/// Resolve RFC 8693 delegation versus impersonation before caller authentication.
///
/// In `Both`, request shape is the dispatch signal: an `actor_token` selects
/// delegation, and its absence selects the private_key_jwt impersonation path.
fn effective_exchange_mode(
    config: &RuntimeConfig,
    request: &ExchangeRequest,
    empty_actor_token_supplied: bool,
) -> EffectiveExchangeMode {
    match config.token_exchange_mode {
        TokenExchangeMode::Delegation => EffectiveExchangeMode::Delegation,
        TokenExchangeMode::Impersonation => EffectiveExchangeMode::Impersonation,
        TokenExchangeMode::Both => {
            if request.actor_token.is_some() || empty_actor_token_supplied {
                EffectiveExchangeMode::Delegation
            } else {
                EffectiveExchangeMode::Impersonation
            }
        }
    }
}

/// Validate RFC 7523 private_key_jwt when any client-auth parameter is present.
///
/// This is intentionally stateless. Replay recording happens only after subject,
/// target, scope, actor/impersonation, and signing preconditions all pass.
fn authenticate_client_if_present(
    state: &HttpState,
    request: &ExchangeRequest,
    mode: EffectiveExchangeMode,
) -> Result<Option<AssertionClaims>, HttpError> {
    let has_client_auth = request.client_assertion.is_some()
        || request.client_assertion_type.is_some()
        || request.client_id.is_some();

    if mode == EffectiveExchangeMode::Impersonation {
        if request.actor_token.is_some() {
            return Err(HttpError::invalid_client(
                "impersonation requires client_assertion, not actor_token",
            ));
        }
        if !has_client_auth {
            return Err(HttpError::invalid_client("impersonation requires client_assertion"));
        }
    }

    if matches!(state.config.client_auth_policy, ClientAuthPolicy::PrivateKeyJwtRequired)
        && !has_client_auth
    {
        return Err(HttpError::invalid_client("client_assertion required by CLIENT_AUTH_POLICY"));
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
            return Err(HttpError::invalid_client(format!("{field} present but empty")));
        }
    }

    validate_client_assertion_type(request)?;
    let assertion = request
        .client_assertion
        .as_deref()
        .ok_or_else(|| HttpError::invalid_client("client_assertion required"))?;
    let audiences = vec![state.config.our_issuer.clone(), state.token_endpoint()];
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
        },
    )
    .map_err(|err| HttpError::invalid_client(err.message))?;

    if !state.config.client_ids.contains(&claims.sub) {
        return Err(HttpError::invalid_client(format!("client {:?} not permitted", claims.sub)));
    }
    if let Some(client_id) = request.client_id.as_deref()
        && client_id != claims.sub
    {
        return Err(HttpError::invalid_client(
            "client_id does not match the authenticated client_assertion",
        ));
    }
    client_assertion_jti(&claims)?;
    if mode == EffectiveExchangeMode::Delegation && request.actor_token.is_none() {
        return Err(HttpError::invalid_request("actor_token required for delegation"));
    }
    Ok(Some(claims))
}

fn key_binding_registry(state: &HttpState) -> BTreeSet<String> {
    let mut identities = state.config.actor_ids.clone();
    identities.extend(state.config.client_ids.iter().cloned());
    identities
}

fn record_client_assertion_replay(
    state: &HttpState,
    claims: &AssertionClaims,
    now: i64,
) -> Result<(), HttpError> {
    let jti = client_assertion_jti(claims)?;
    state
        .replay
        .check_and_record(&format!("ca:{}:{jti}", claims.sub), claims.exp, now)
        .map_err(map_client_assertion_replay_error)
}

fn client_assertion_jti(claims: &AssertionClaims) -> Result<&str, HttpError> {
    claims
        .jti
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| HttpError::invalid_client("client_assertion jti must be a non-empty string"))
}

fn validate_request_params(
    request: &ExchangeRequest,
    max_token_len: usize,
) -> Result<(), HttpError> {
    if request.grant_type.is_empty() {
        return Err(HttpError::invalid_request("grant_type is required"));
    }
    if request.grant_type != TOKEN_EXCHANGE_GRANT_TYPE {
        return Err(HttpError::unsupported_grant_type(format!(
            "grant_type must be {TOKEN_EXCHANGE_GRANT_TYPE}"
        )));
    }
    if request.subject_token.is_empty() || request.subject_token_type.is_empty() {
        return Err(HttpError::invalid_request(
            "subject_token and subject_token_type are required",
        ));
    }
    if request.subject_token.len() > max_token_len {
        return Err(HttpError::invalid_request("subject_token too large"));
    }
    if let Some(actor_token) = &request.actor_token {
        if actor_token.is_empty() {
            return Err(HttpError::invalid_request("actor_token must be a non-empty string"));
        }
        if actor_token.len() > max_token_len {
            return Err(HttpError::invalid_request("actor_token too large"));
        }
        if request.actor_token_type.as_deref().unwrap_or("").is_empty() {
            return Err(HttpError::invalid_request(
                "actor_token_type required when actor_token is present",
            ));
        }
    }
    if request.actor_token_type.is_some() && request.actor_token.is_none() {
        return Err(HttpError::invalid_request("actor_token_type present without actor_token"));
    }
    if !is_supported_input_token_type(&request.subject_token_type) {
        return Err(HttpError::invalid_request(format!(
            "unsupported subject_token_type {}",
            request.subject_token_type
        )));
    }
    if let Some(actor_type) = &request.actor_token_type
        && !is_supported_input_token_type(actor_type)
    {
        return Err(HttpError::invalid_request(format!(
            "unsupported actor_token_type {actor_type}"
        )));
    }
    if let Some(requested_type) = &request.requested_token_type
        && !is_supported_requested_token_type(requested_type)
    {
        return Err(HttpError::invalid_request(format!(
            "unsupported requested_token_type {requested_type}"
        )));
    }
    for (field, value) in [
        ("scope", request.scope.as_ref()),
        ("audience", request.audience.as_ref()),
        ("resource", request.resource.as_ref()),
        ("client_assertion", request.client_assertion.as_ref()),
    ] {
        if let Some(value) = value
            && value.len() > max_token_len
        {
            return Err(HttpError::invalid_request(format!("{field} too large")));
        }
    }
    Ok(())
}

fn validate_client_assertion_type(request: &ExchangeRequest) -> Result<(), HttpError> {
    if request.client_assertion_type.as_deref() != Some(CLIENT_ASSERTION_TYPE) {
        return Err(HttpError::invalid_client(format!(
            "client_assertion_type must be {CLIENT_ASSERTION_TYPE}"
        )));
    }
    Ok(())
}

fn is_supported_input_token_type(value: &str) -> bool {
    matches!(value, ACCESS_TOKEN_TYPE | JWT_TOKEN_TYPE)
}

fn is_supported_requested_token_type(value: &str) -> bool {
    value == ACCESS_TOKEN_TYPE
}

fn verify_actor_token(
    state: &HttpState,
    actor_token: &str,
    subject_token: &str,
) -> Result<AssertionClaims, HttpError> {
    let audiences = vec![state.config.our_issuer.clone(), state.token_endpoint()];
    let key_binding_registry = key_binding_registry(state);
    verify_assertion_with_allowed_algs(
        actor_token,
        &state.actor_jwks,
        &state.config.inbound_assertion_algs,
        AssertionVerificationOptions {
            expected_issuer: &state.config.our_issuer,
            expected_audiences: &audiences,
            clock_skew_leeway: state.config.clock_skew_leeway,
            max_ttl: state.config.assertion_max_ttl,
            binding_subject_token: Some(subject_token),
            require_subject_binding: state.config.require_subject_binding,
            key_binding_registry: Some(&key_binding_registry),
        },
    )
    .map_err(|err| HttpError::invalid_client(err.message))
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

/// Apply exchange-wide authorization gates shared by delegation and impersonation.
///
/// This keeps path-specific policy checks in the route handlers while making the
/// RFC 8693 subject-authorized-actor check run through one helper on both paths.
fn apply_common_gates(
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

pub(crate) fn resolve_target_for_request(
    request: &ExchangeRequest,
    state: &HttpState,
) -> Result<String, HttpError> {
    // #161: RFC 8693 §2.2.2 assigns `invalid_target` to both audience and resource
    // target-service errors. An empty audience is the same class of empty-target
    // condition as an empty resource and must use the same code.
    if request.audience.as_deref() == Some("") {
        return Err(HttpError::invalid_target("audience must not be empty"));
    }
    if request.resource.as_deref() == Some("") {
        return Err(HttpError::invalid_target("resource must not be empty"));
    }
    let target = resolve_target(request.audience.as_deref(), request.resource.as_deref())
        .map_err(map_core_error)?;
    if state.config.target_policy.get(&target).is_none() {
        return Err(HttpError::invalid_target(format!("unknown/forbidden target {target:?}")));
    }
    Ok(target)
}

fn signing_decision_for_target(
    state: &HttpState,
    target: &str,
) -> Result<SigningDecision, HttpError> {
    // The minted-token signing algorithm is selected only from deployment-owned
    // STS/target policy. RFC 8693 form inputs do not negotiate or override it.
    let policy =
        state.config.target_policy.get(target).ok_or_else(|| {
            HttpError::invalid_target(format!("unknown/forbidden target {target:?}"))
        })?;
    let alg = state.signer.alg().to_string();
    let alg_is_pqc = is_pqc_jws_alg(&alg);

    if !policy.accepted_token_signing_algs.is_empty()
        && !policy.accepted_token_signing_algs.contains(&alg)
    {
        return Err(HttpError::invalid_target(
            "target does not accept the configured token signing algorithm",
        ));
    }

    if policy.pqc_required && !alg_is_pqc {
        return Err(HttpError::invalid_target(
            "target requires PQC token signing but the runtime signer is non-PQC",
        ));
    }

    if state.config.pqc_preferred && alg_is_pqc && !state.config.pqc_preferred_algs.contains(&alg) {
        return Err(HttpError::invalid_target(
            "configured PQC token signing algorithm is not allowed by STS_PQC_PREFERRED_ALGS",
        ));
    }

    if state.config.pqc_preferred && !alg_is_pqc {
        if !state.config.allow_non_pqc {
            return Err(HttpError::invalid_target(
                "PQC token signing is preferred and non-PQC fallback is disabled",
            ));
        }
        // Non-PQC issuance under a PQC-preferred profile is observable by design;
        // this keeps fallback explicit and audit-visible instead of silent.
        return Ok(SigningDecision {
            alg,
            pqc_fallback: true,
            pqc_fallback_reason: Some("pqc_signer_not_selected"),
        });
    }

    Ok(SigningDecision { alg, pqc_fallback: false, pqc_fallback_reason: None })
}

fn resolve_scope_for_request(
    request: &ExchangeRequest,
    state: &HttpState,
    subject_claims: &SubjectTokenClaims,
    target: &str,
) -> Result<String, HttpError> {
    let policy =
        state.config.target_policy.get(target).ok_or_else(|| {
            HttpError::invalid_target(format!("unknown/forbidden target {target:?}"))
        })?;
    let allowed = join_scopes(&policy.allowed_scopes);
    let default_scope = join_scopes(&policy.default_scopes);
    // RFC 8693 §2.1: `scope` is OPTIONAL. When the client omits it, the AS issues
    // for its default scope for the target — it MUST NOT reject. Fallback chain
    // (#158): explicit request → configured default_scopes → the target's
    // allowed_scopes (the AS's default grant for that target). Previously, a
    // target with allowed_scopes but no default_scopes left requested_scope=None,
    // which downscoped to empty and errored invalid_scope on a spec-legal request.
    let requested_scope = request
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| (!default_scope.is_empty()).then_some(default_scope.as_str()))
        .or_else(|| (!allowed.is_empty()).then_some(allowed.as_str()));
    downscope(
        requested_scope,
        &allowed,
        subject_scope_string(subject_claims)?.as_deref(),
        state.config.subject_scope_bound_required,
    )
    .map_err(map_core_error)
}

fn subject_scope_string(claims: &SubjectTokenClaims) -> Result<Option<String>, HttpError> {
    let mut scopes = BTreeSet::new();
    if let Some(scope) = &claims.scope {
        scopes.extend(scope.split_whitespace().map(ToString::to_string));
    }
    match &claims.scp {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(scope)) => {
            scopes.extend(scope.split_whitespace().map(ToString::to_string));
        }
        Some(serde_json::Value::Array(values)) => {
            for value in values {
                let Some(scope) = value.as_str() else {
                    return Err(HttpError::invalid_request("malformed scope claim"));
                };
                scopes.extend(scope.split_whitespace().map(ToString::to_string));
            }
        }
        Some(_) => return Err(HttpError::invalid_request("malformed scope claim")),
    }
    Ok((!scopes.is_empty()).then(|| join_scopes(&scopes)))
}

fn map_core_error(err: sts_core::CoreError) -> HttpError {
    match err.kind {
        sts_core::CoreErrorKind::InvalidRequest => HttpError::invalid_request(err.message),
        sts_core::CoreErrorKind::InvalidClient => HttpError::invalid_client(err.message),
        sts_core::CoreErrorKind::InvalidTarget => HttpError::invalid_target(err.message),
        sts_core::CoreErrorKind::InvalidScope => HttpError::invalid_scope(err.message),
    }
}

fn map_subject_verify_error(err: &VerifyError) -> HttpError {
    // #216: RFC 8693 §2.2.1 — "if either the subject_token or actor_token are
    // invalid for any reason … the value of the error parameter MUST be the
    // invalid_request error code." A bad audience/issuer/lifetime/signature on the
    // subject token is exactly "subject_token invalid", so all of these map to
    // invalid_request (not invalid_grant, which §2.2.1 does not use here).
    match err.kind {
        VerifyErrorKind::InvalidAudience
        | VerifyErrorKind::InvalidIssuer
        | VerifyErrorKind::InvalidLifetime
        | VerifyErrorKind::InvalidToken
        | VerifyErrorKind::InvalidClaims => HttpError::invalid_request(err.message.clone()),
        _ => HttpError::invalid_request(err.message.clone()),
    }
}

fn map_replay_error(err: sts_replay::ReplayError) -> HttpError {
    match err.kind {
        ReplayErrorKind::InvalidRequest | ReplayErrorKind::ReplayDetected => {
            HttpError::invalid_request(err.message)
        }
        ReplayErrorKind::StoreFull => HttpError::service_unavailable(err.message),
    }
}

fn map_client_assertion_replay_error(err: sts_replay::ReplayError) -> HttpError {
    match err.kind {
        ReplayErrorKind::InvalidRequest => HttpError::invalid_client(err.message),
        ReplayErrorKind::ReplayDetected => {
            HttpError::invalid_client("client_assertion replay detected")
        }
        ReplayErrorKind::StoreFull => HttpError::service_unavailable(err.message),
    }
}

fn map_dpop_error(err: DpopError) -> HttpError {
    HttpError::invalid_dpop_proof(err.message)
}

fn map_dpop_replay_error(err: sts_replay::ReplayError) -> HttpError {
    match err.kind {
        ReplayErrorKind::InvalidRequest | ReplayErrorKind::ReplayDetected => {
            HttpError::invalid_dpop_proof("DPoP proof replay detected")
        }
        ReplayErrorKind::StoreFull => HttpError::service_unavailable(err.message),
    }
}
