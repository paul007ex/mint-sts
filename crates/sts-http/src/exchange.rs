use super::*;

#[path = "exchange/client_auth.rs"]
mod client_auth;
#[path = "exchange/dpop.rs"]
mod dpop;
#[path = "exchange/gates.rs"]
mod gates;
#[path = "exchange/policy.rs"]
mod policy;
#[path = "exchange/token_lifecycle.rs"]
mod token_lifecycle;

use client_auth::{
    authenticate_client_if_present, authenticate_online_client, key_binding_registry,
    record_client_assertion_replay,
};
use dpop::{record_dpop_replay, token_type_for_sender, validate_dpop_header};
use gates::apply_common_gates;
pub(crate) use policy::resolve_target_for_request;
use policy::{resolve_scope_for_request, signing_decision_for_target};
use state::ExchangeAuditEvent;
use token_lifecycle::{introspection_response_for_token, verified_sts_access_token};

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
        state
            .revocations
            .revoke(&token, token_claims.exp, unix_now(), state.config.max_seen_jti)
            .await?;
    }
    Ok((StatusCode::OK, token_headers()).into_response())
}

pub(crate) async fn token(
    headers: HeaderMap,
    State(state): State<HttpState>,
    body: Bytes,
) -> Result<(HeaderMap, Json<TokenResponse>), HttpError> {
    let mut audit_context = ExchangeAuditContext::default();
    let metrics = state.metrics.clone();
    let result = token_inner(headers, state.clone(), body, &mut audit_context).await;
    metrics.record_exchange(&result);

    match result {
        Ok((headers, response, jti)) => {
            audit_context.jti = Some(jti);
            state.record_exchange_audit(&audit_context.to_event(
                "allow",
                "exchange completed".to_string(),
                unix_now(),
            ));
            Ok((headers, response))
        }
        Err(error) => {
            state.record_exchange_audit(&audit_context.to_event(
                "deny",
                error.description.clone(),
                unix_now(),
            ));
            Err(error)
        }
    }
}

async fn token_inner(
    headers: HeaderMap,
    state: HttpState,
    body: Bytes,
    audit_context: &mut ExchangeAuditContext,
) -> Result<(HeaderMap, Json<TokenResponse>, String), HttpError> {
    let form = parse_token_form(&headers, &body)?;
    let empty_actor_token_supplied = form.empty_actor_token_supplied;
    let request = form.into_exchange_request();
    validate_request_params(&request, state.config.max_token_len)?;
    let target = resolve_target_for_request(&request, &state)?;
    audit_context.target = Some(target.clone());
    let mode = effective_exchange_mode(&state.config, &request, empty_actor_token_supplied);
    audit_context.mode = mode.label();
    let client_claims = authenticate_client_if_present(&state, &request, mode)?;
    audit_context.client_id = client_claims.as_ref().map(|claims| claims.sub.clone());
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

    let scope = resolve_scope_for_request(&request, &state, &subject_claims, &target)?;
    audit_context.scope = Some(scope.clone());
    let subject_sub = subject_claims
        .sub
        .clone()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| HttpError::invalid_grant("subject token missing sub"))?;
    audit_context.subject_sub = Some(subject_sub.clone());
    let exchange = VerifiedExchange {
        subject_claims,
        subject_sub,
        target,
        scope,
        client_claims,
        dpop_binding,
    };

    match mode {
        EffectiveExchangeMode::Delegation => {
            exchange_delegation(state, request, exchange, audit_context).await
        }
        EffectiveExchangeMode::Impersonation => {
            exchange_impersonation(state, request, exchange, audit_context).await
        }
    }
}

#[derive(Debug, Default)]
struct ExchangeAuditContext {
    mode: &'static str,
    subject_sub: Option<String>,
    actor_sub: Option<String>,
    client_id: Option<String>,
    target: Option<String>,
    scope: Option<String>,
    jti: Option<String>,
}

impl ExchangeAuditContext {
    fn to_event(
        &self,
        decision: &'static str,
        reason: String,
        timestamp: i64,
    ) -> ExchangeAuditEvent {
        ExchangeAuditEvent {
            timestamp,
            mode: self.mode,
            decision,
            reason,
            subject_sub: self.subject_sub.clone(),
            actor_sub: self.actor_sub.clone(),
            client_id: self.client_id.clone(),
            target: self.target.clone(),
            scope: self.scope.clone(),
            jti: self.jti.clone(),
        }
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

async fn exchange_delegation(
    state: HttpState,
    request: ExchangeRequest,
    exchange: VerifiedExchange,
    audit_context: &mut ExchangeAuditContext,
) -> Result<(HeaderMap, Json<TokenResponse>, String), HttpError> {
    let client_authenticated = exchange.client_claims.is_some();
    let actor_token = request.actor_token.as_deref().ok_or_else(|| {
        if client_authenticated {
            HttpError::invalid_request("actor_token required for delegation")
        } else {
            HttpError::invalid_client_auth_failed("client auth required for this exchange")
        }
    })?;
    let actor_claims = verify_actor_token(&state, actor_token, &request.subject_token)?;
    audit_context.actor_sub = Some(actor_claims.sub.clone());
    let authenticated_client_sub =
        exchange.client_claims.as_ref().map(|claims| claims.sub.as_str());
    audit_context.client_id =
        Some(delegation_client_id(authenticated_client_sub, actor_claims.sub.as_str()));
    apply_common_gates(&state, &exchange, &actor_claims, EffectiveExchangeMode::Delegation)?;
    let signing_decision = signing_decision_for_target(&state, &exchange.target)?;

    let now = unix_now();
    let exp = [now + state.config.scoped_token_ttl, exchange.subject_claims.exp, actor_claims.exp]
        .into_iter()
        .min()
        .unwrap_or(now + state.config.scoped_token_ttl);
    let expires_in = usable_issued_lifetime(exp, now)?;
    let prior_act = exchange.subject_claims.act.as_ref().map(act_claim_from_value).transpose()?;
    let act = build_act(actor_claims.sub.clone(), prior_act);
    let actor_jti =
        actor_claims.jti.as_deref().filter(|value| !value.trim().is_empty()).ok_or_else(|| {
            HttpError::invalid_client_auth_failed("actor_token jti must be a non-empty string")
        })?;
    state
        .replay
        .check_and_record(&format!("act:{}:{actor_jti}", actor_claims.sub), actor_claims.exp, now)
        .await
        .map_err(map_replay_error)?;
    if let Some(client_claims) = &exchange.client_claims {
        record_client_assertion_replay(&state, client_claims, now).await?;
    }
    if let Some(binding) = &exchange.dpop_binding {
        record_dpop_replay(&state, binding, now).await?;
    }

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
    let jti = payload.jti.clone();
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
            expires_in,
            scope: exchange.scope,
            signing_alg_selected: signing_decision.alg,
            pqc_fallback: signing_decision.pqc_fallback,
            pqc_fallback_reason: signing_decision.pqc_fallback_reason.map(ToString::to_string),
        }),
        jti,
    ))
}

async fn exchange_impersonation(
    state: HttpState,
    request: ExchangeRequest,
    exchange: VerifiedExchange,
    audit_context: &mut ExchangeAuditContext,
) -> Result<(HeaderMap, Json<TokenResponse>, String), HttpError> {
    if request.actor_token.is_some() {
        return Err(HttpError::invalid_client_auth_failed(
            "impersonation requires client_assertion",
        ));
    }
    let client_claims = exchange.client_claims.as_ref().ok_or_else(|| {
        HttpError::invalid_client_auth_failed("impersonation requires client_assertion")
    })?;
    audit_context.actor_sub = Some(client_claims.sub.clone());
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
    let exp = [now + state.config.scoped_token_ttl, exchange.subject_claims.exp, client_claims.exp]
        .into_iter()
        .min()
        .unwrap_or(now + state.config.scoped_token_ttl);
    let expires_in = usable_issued_lifetime(exp, now)?;
    record_client_assertion_replay(&state, client_claims, now).await?;
    if let Some(binding) = &exchange.dpop_binding {
        record_dpop_replay(&state, binding, now).await?;
    }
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
    let jti = payload.jti.clone();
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
            expires_in,
            scope: exchange.scope,
            signing_alg_selected: signing_decision.alg,
            pqc_fallback: signing_decision.pqc_fallback,
            pqc_fallback_reason: signing_decision.pqc_fallback_reason.map(ToString::to_string),
        }),
        jti,
    ))
}

impl EffectiveExchangeMode {
    fn label(self) -> &'static str {
        match self {
            Self::Delegation => "delegation",
            Self::Impersonation => "impersonation",
        }
    }
}

fn usable_issued_lifetime(exp: i64, now: i64) -> Result<i64, HttpError> {
    if exp <= now {
        return Err(HttpError::invalid_request(
            "issued token lifetime exhausted by input token expiry",
        ));
    }
    Ok(exp.saturating_sub(now))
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
    .map_err(|err| HttpError::invalid_client_auth_failed(err.message))
}

fn map_subject_verify_error(err: &VerifyError) -> HttpError {
    // #216: RFC 8693 §2.2.1 — "if either the subject_token or actor_token are
    // invalid for any reason … the value of the error parameter MUST be the
    // invalid_request error code." A bad audience/issuer/lifetime/signature on the
    // subject token is exactly "subject_token invalid", so all of these map to
    // invalid_request (not invalid_grant, which §2.2.1 does not use here).
    //
    // #301: keep the public description stable and generic. Low-level compact-JWS,
    // parser, claim, issuer, or audience details belong in server-side telemetry,
    // not the OAuth response body.
    match err.kind {
        VerifyErrorKind::InvalidAudience
        | VerifyErrorKind::InvalidIssuer
        | VerifyErrorKind::InvalidLifetime
        | VerifyErrorKind::InvalidToken
        | VerifyErrorKind::InvalidClaims => {
            HttpError::invalid_request("subject_token is malformed or invalid")
        }
        _ => HttpError::invalid_request("subject_token is malformed or invalid"),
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
