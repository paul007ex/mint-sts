use super::*;

#[path = "exchange/actor.rs"]
mod actor;
#[path = "exchange/audit.rs"]
mod audit;
#[path = "exchange/client_auth.rs"]
mod client_auth;
#[path = "exchange/dpop.rs"]
mod dpop;
#[path = "exchange/errors.rs"]
mod errors;
#[path = "exchange/gates.rs"]
mod gates;
#[path = "exchange/online.rs"]
mod online;
#[path = "exchange/response.rs"]
mod response;
#[path = "exchange/subject.rs"]
mod subject;
#[path = "exchange/token_lifecycle.rs"]
mod token_lifecycle;

use actor::verify_actor_token;
use audit::ExchangeAuditContext;
use client_auth::{authenticate_client_if_present, record_client_assertion_replay};
use dpop::{record_dpop_replay, validate_dpop_header};
use gates::apply_common_gates;
pub(crate) use online::{introspect, revoke};
use response::sign_token_response;
use subject::verify_subject_exchange;
use token_lifecycle::{
    plan_delegation_issuance, plan_impersonation_issuance, record_replay_records,
};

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
            audit_context.jti_sha256_prefix = Some(sha256_hex_prefix(&jti));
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
    let planner = state.exchange_planner().map_err(HttpError::from)?;
    planner.validate_request(&request).map_err(HttpError::from)?;
    let target_for_audit = planner.resolve_target(&request).map_err(HttpError::from)?;
    audit_context.target = Some(target_for_audit.clone());
    let mode = planner.effective_mode(&request, empty_actor_token_supplied);
    audit_context.mode = mode.label();
    let client_claims = authenticate_client_if_present(&state, &request, mode)?;
    audit_context.client_id = client_claims.as_ref().map(|claims| claims.sub.clone());
    let dpop_binding = validate_dpop_header(&headers, &state, unix_now())?;

    let verified_subject = verify_subject_exchange(&state, &request.subject_token)?;

    let plan = planner
        .plan(
            &request,
            SubjectScope {
                scope: verified_subject.claims.scope.as_deref(),
                scp: verified_subject.claims.scp.as_ref(),
            },
            empty_actor_token_supplied,
        )
        .map_err(HttpError::from)?;
    debug_assert_eq!(plan.mode, mode);
    debug_assert_eq!(plan.target, target_for_audit);
    audit_context.scope = Some(plan.scope.clone());
    audit_context.subject_sub = Some(verified_subject.sub.clone());
    let exchange = VerifiedExchange {
        subject_claims: verified_subject.claims,
        subject_sub: verified_subject.sub,
        target: plan.target,
        scope: plan.scope,
        signing_decision: plan.signing_decision,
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

    let now = unix_now();
    let plan = plan_delegation_issuance(&state, &exchange, &actor_claims, now)?;
    record_replay_records(&state, &plan.replay_records, now).await?;
    if let Some(client_claims) = &exchange.client_claims {
        record_client_assertion_replay(&state, client_claims, now).await?;
    }
    if let Some(binding) = &exchange.dpop_binding {
        record_dpop_replay(&state, binding, now).await?;
    }

    sign_token_response(state, plan, &exchange.dpop_binding)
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
    validate_impersonation_policy(
        &state.config.impersonation_policy,
        &client_claims.sub,
        &exchange.target,
        &exchange.subject_sub,
    )
    .map_err(HttpError::from)?;
    apply_common_gates(&state, &exchange, client_claims, EffectiveExchangeMode::Impersonation)?;

    let now = unix_now();
    let plan = plan_impersonation_issuance(&state, &exchange, client_claims, now)?;
    record_client_assertion_replay(&state, client_claims, now).await?;
    if let Some(binding) = &exchange.dpop_binding {
        record_dpop_replay(&state, binding, now).await?;
    }
    sign_token_response(state, plan, &exchange.dpop_binding)
}
