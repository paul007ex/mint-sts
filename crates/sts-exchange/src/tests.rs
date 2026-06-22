use super::*;
use std::collections::{BTreeMap, BTreeSet};
use sts_config::{
    ImpersonationPolicy, ImpersonationPolicyEntry, ImpersonationSelector, TargetPolicy,
    TargetPolicyEntry, TrustedActorIssuer,
};
use sts_core::{
    ACCESS_TOKEN_TYPE, ActClaim, ExchangeRequest, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE,
};

fn target_policy() -> TargetPolicy {
    let mut targets = BTreeMap::new();
    targets.insert(
        "api://target".to_string(),
        TargetPolicyEntry {
            allowed_scopes: ["read".to_string(), "write".to_string()].into_iter().collect(),
            default_scopes: ["read".to_string()].into_iter().collect(),
            allowed_actors: BTreeSet::new(),
            allowed_clients: BTreeSet::new(),
            accepted_token_signing_algs: BTreeSet::new(),
            pqc_required: false,
            require_dpop: false,
        },
    );
    TargetPolicy { targets }
}

fn impersonation_policy() -> ImpersonationPolicy {
    let mut clients = BTreeMap::new();
    clients.insert(
        "client-a".to_string(),
        ImpersonationPolicyEntry {
            targets: ImpersonationSelector::Values(["api://target".to_string()].into()),
            subjects: ImpersonationSelector::Values(["alice@example.com".to_string()].into()),
        },
    );
    ImpersonationPolicy { clients }
}

fn valid_request() -> ExchangeRequest {
    ExchangeRequest {
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE.to_string(),
        subject_token: "subject.jwt".to_string(),
        subject_token_type: ACCESS_TOKEN_TYPE.to_string(),
        actor_token: Some("actor.jwt".to_string()),
        actor_token_type: Some(JWT_TOKEN_TYPE.to_string()),
        audience: Some("api://target".to_string()),
        ..ExchangeRequest::default()
    }
}

#[test]
fn validate_request_params_accepts_supported_profile() {
    assert_eq!(validate_request_params(&valid_request(), 128), Ok(()));
}

#[test]
fn validate_request_params_rejects_missing_grant_type() {
    let mut request = valid_request();
    request.grant_type.clear();

    let error = validate_request_params(&request, 128).expect_err("missing grant must fail");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(error.description(), "grant_type is required");
}

#[test]
fn validate_request_params_rejects_unsupported_grant_type() {
    let mut request = valid_request();
    request.grant_type = "client_credentials".to_string();

    let error = validate_request_params(&request, 128).expect_err("unsupported grant must fail");
    assert_eq!(error.kind(), ExchangeErrorKind::UnsupportedGrantType);
    assert_eq!(
        error.description(),
        "grant_type must be urn:ietf:params:oauth:grant-type:token-exchange"
    );
}

#[test]
fn validate_request_params_rejects_missing_subject_fields() {
    let mut request = valid_request();
    request.subject_token.clear();

    let error = validate_request_params(&request, 128).expect_err("subject token must fail");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(error.description(), "subject_token and subject_token_type are required");
}

#[test]
fn validate_request_params_rejects_actor_token_without_type() {
    let mut request = valid_request();
    request.actor_token_type = None;

    let error = validate_request_params(&request, 128).expect_err("actor type must fail");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(error.description(), "actor_token_type required when actor_token is present");
}

#[test]
fn validate_request_params_rejects_actor_token_type_without_actor_token() {
    let mut request = valid_request();
    request.actor_token = None;

    let error = validate_request_params(&request, 128).expect_err("split actor fields fail");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(error.description(), "actor_token_type present without actor_token");
}

#[test]
fn validate_request_params_rejects_unsupported_requested_token_type() {
    let mut request = valid_request();
    request.requested_token_type = Some(JWT_TOKEN_TYPE.to_string());

    let error = validate_request_params(&request, 128).expect_err("requested type must fail");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(
        error.description(),
        "unsupported requested_token_type urn:ietf:params:oauth:token-type:jwt"
    );
}

#[test]
fn effective_exchange_mode_dispatches_both_by_actor_shape() {
    let delegation = valid_request();
    assert_eq!(
        effective_exchange_mode(ConfiguredExchangeMode::Both, &delegation, false),
        EffectiveExchangeMode::Delegation
    );

    let mut impersonation = valid_request();
    impersonation.actor_token = None;
    impersonation.actor_token_type = None;
    assert_eq!(
        effective_exchange_mode(ConfiguredExchangeMode::Both, &impersonation, false),
        EffectiveExchangeMode::Impersonation
    );
}

#[test]
fn effective_exchange_mode_keeps_empty_actor_token_in_delegation_path() {
    let mut request = valid_request();
    request.actor_token = None;
    request.actor_token_type = None;

    assert_eq!(
        effective_exchange_mode(ConfiguredExchangeMode::Both, &request, true),
        EffectiveExchangeMode::Delegation
    );
}

#[test]
fn resolve_target_for_request_rejects_unknown_target_as_invalid_target() {
    let mut request = valid_request();
    request.audience = Some("api://unknown".to_string());

    let error = resolve_target_for_request(&request, &target_policy())
        .expect_err("unknown target must fail");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidTarget);
    assert_eq!(error.description(), "requested target is unknown or not permitted");
}

// #161: RFC 8693 §2.2.2 groups `resource` and `audience` as one category of
// target-service parameter and assigns the `invalid_target` error code to both.
#[test]
fn resolve_target_for_request_rejects_empty_audience_as_invalid_target() {
    let request = ExchangeRequest { audience: Some(String::new()), ..valid_request() };

    let error = resolve_target_for_request(&request, &target_policy())
        .expect_err("empty audience must be rejected");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidTarget);
}

#[test]
fn resolve_target_for_request_rejects_empty_resource_as_invalid_target() {
    let request = ExchangeRequest { resource: Some(String::new()), ..valid_request() };

    let error = resolve_target_for_request(&request, &target_policy())
        .expect_err("empty resource must be rejected");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidTarget);
}

#[test]
fn resolve_scope_for_request_falls_back_to_default_scope() {
    let mut request = valid_request();
    request.scope = None;

    let scope = resolve_scope_for_request(
        &request,
        &target_policy(),
        Some("read write admin"),
        None,
        "api://target",
        true,
    );
    assert_eq!(scope, Ok("read".to_string()));
}

#[test]
fn resolve_scope_for_request_rejects_malformed_scp_claim() {
    let request = valid_request();
    let malformed_scp = serde_json::json!(["read", 42]);

    let error = resolve_scope_for_request(
        &request,
        &target_policy(),
        None,
        Some(&malformed_scp),
        "api://target",
        true,
    )
    .expect_err("malformed scp must fail");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(error.description(), "malformed scope claim");
}

#[test]
fn signing_decision_for_target_records_explicit_non_pqc_fallback() {
    let decision = signing_decision_for_target(
        &target_policy(),
        "api://target",
        "RS256",
        true,
        &["ML-DSA-65".to_string()],
        true,
    );
    assert_eq!(
        decision,
        Ok(SigningDecision {
            alg: "RS256".to_string(),
            pqc_fallback: true,
            pqc_fallback_reason: Some("pqc_signer_not_selected"),
        })
    );
}

#[test]
fn signing_decision_for_target_rejects_required_pqc_when_signer_is_classical() {
    let mut policy = target_policy();
    assert!(policy.targets.contains_key("api://target"));
    if let Some(target) = policy.targets.get_mut("api://target") {
        target.pqc_required = true;
    }

    let error = signing_decision_for_target(&policy, "api://target", "RS256", false, &[], false)
        .expect_err("PQC-required target must reject RS256");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidTarget);
    assert_eq!(
        error.description(),
        "target requires PQC token signing but the runtime signer is non-PQC"
    );
}

#[test]
fn configured_exchange_mode_maps_runtime_config_values() {
    assert_eq!(
        configured_exchange_mode(sts_config::TokenExchangeMode::Delegation),
        ConfiguredExchangeMode::Delegation
    );
    assert_eq!(
        configured_exchange_mode(sts_config::TokenExchangeMode::Impersonation),
        ConfiguredExchangeMode::Impersonation
    );
    assert_eq!(
        configured_exchange_mode(sts_config::TokenExchangeMode::Both),
        ConfiguredExchangeMode::Both
    );
}

#[test]
fn exchange_planner_builder_accepts_string_like_algorithm_inputs() {
    let planner_result = ExchangePlanner::builder()
        .max_token_len(128)
        .token_exchange_mode(ConfiguredExchangeMode::Both)
        .target_policy(target_policy())
        .signer_alg("ML-DSA-65")
        .pqc_preferred(true)
        .pqc_preferred_algs(["ML-DSA-65", "ML-DSA-87"])
        .allow_non_pqc(false)
        .subject_scope_bound_required(true)
        .build();
    assert!(planner_result.is_ok(), "complete explicit config should build");
    let Ok(planner) = planner_result else {
        return;
    };

    let plan_result = planner.plan(
        &valid_request(),
        SubjectScope { scope: Some("read write"), scp: None },
        false,
    );
    assert!(plan_result.is_ok(), "valid request should plan: {plan_result:?}");
    let Ok(plan) = plan_result else {
        return;
    };
    assert_eq!(plan.mode, EffectiveExchangeMode::Delegation);
    assert_eq!(plan.target, "api://target");
    assert_eq!(plan.scope, "read");
    assert_eq!(
        plan.signing_decision,
        SigningDecision {
            alg: "ML-DSA-65".to_string(),
            pqc_fallback: false,
            pqc_fallback_reason: None,
        }
    );
}

#[test]
fn exchange_planner_builder_requires_explicit_security_knobs() {
    let error = ExchangePlanner::builder()
        .max_token_len(128)
        .token_exchange_mode(ConfiguredExchangeMode::Both)
        .target_policy(target_policy())
        .signer_alg("RS256")
        .pqc_preferred(false)
        .pqc_preferred_algs(["ML-DSA-65"])
        .allow_non_pqc(true)
        .build()
        .expect_err("missing subject-scope policy must fail closed");

    assert_eq!(error.kind(), ExchangeErrorKind::InvalidTarget);
    assert_eq!(error.description(), "subject_scope_bound_required is required");
}

// #179: RFC 8693 §4.3 / RFC 9068 §2.2 — the minted client_id names the OAuth
// client that requested the token. When a distinct client authenticated via
// client_assertion, the minted client_id is that client (NOT the actor); the
// actor is preserved separately in act.sub. With no client authentication, the
// actor is the fallback. (Verified live: distinct actor=databricks-mcp /
// client=chat-mcp minted client_id=chat-mcp, act.sub=databricks-mcp.)
#[test]
fn delegation_client_id_prefers_authenticated_client_over_actor() {
    assert_eq!(delegation_client_id(Some("chat-mcp"), "databricks-mcp"), "chat-mcp");
    assert_eq!(delegation_client_id(None, "databricks-mcp"), "databricks-mcp");
    assert_eq!(delegation_client_id(Some("chat-mcp"), "chat-mcp"), "chat-mcp");
}

#[test]
fn issued_token_exp_is_capped_by_sts_subject_and_actor_lifetimes() {
    assert_eq!(issued_token_exp(100, 60, 150, 155), 150);
    assert_eq!(issued_token_exp(100, 60, 180, 140), 140);
    assert_eq!(issued_token_exp(100, 60, 180, 190), 160);
}

#[test]
fn issued_token_exp_saturates_configured_ttl_addition() {
    assert_eq!(issued_token_exp(i64::MAX - 5, 10, i64::MAX, i64::MAX), i64::MAX);
}

#[test]
fn issued_token_payload_preserves_delegation_and_auth_context_claims() {
    let payload = issued_token_payload(IssuedTokenPayloadInput {
        issuer: "https://sts.example.com".to_string(),
        subject: "alice@example.com".to_string(),
        audience: "api://target".to_string(),
        scope: "read".to_string(),
        issued_at: 100,
        expires_at: 160,
        jti: "issued-jti".to_string(),
        client_id: "chat-mcp".to_string(),
        act: Some(ActClaim { sub: "agentgateway".to_string(), iss: None, act: None }),
        cnf_jkt: Some("holder-thumbprint".to_string()),
        auth_time: Some(90),
        acr: Some("urn:example:acr".to_string()),
        amr: vec!["pwd".to_string(), "mfa".to_string()],
    });

    assert_eq!(payload.iss, "https://sts.example.com");
    assert_eq!(payload.sub, "alice@example.com");
    assert_eq!(payload.aud, "api://target");
    assert_eq!(payload.scope, "read");
    assert_eq!(payload.iat, 100);
    assert_eq!(payload.exp, 160);
    assert_eq!(payload.jti, "issued-jti");
    assert_eq!(payload.client_id, "chat-mcp");
    assert_eq!(payload.act.as_ref().map(|act| act.sub.as_str()), Some("agentgateway"));
    assert_eq!(payload.cnf_jkt.as_deref(), Some("holder-thumbprint"));
    assert_eq!(payload.auth_time, Some(90));
    assert_eq!(payload.acr.as_deref(), Some("urn:example:acr"));
    assert_eq!(payload.amr, vec!["pwd".to_string(), "mfa".to_string()]);
}

#[test]
fn issued_token_payload_omits_impersonation_act_claim() {
    let payload = issued_token_payload(IssuedTokenPayloadInput {
        issuer: "https://sts.example.com".to_string(),
        subject: "alice@example.com".to_string(),
        audience: "api://target".to_string(),
        scope: "read".to_string(),
        issued_at: 100,
        expires_at: 160,
        jti: "issued-jti".to_string(),
        client_id: "service-client".to_string(),
        act: None,
        cnf_jkt: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
    });

    assert!(payload.act.is_none());
    assert!(payload.cnf_jkt.is_none());
    assert!(payload.auth_time.is_none());
    assert!(payload.acr.is_none());
    assert!(payload.amr.is_empty());
}

fn test_signing_decision() -> SigningDecision {
    SigningDecision { alg: "RS256".to_string(), pqc_fallback: false, pqc_fallback_reason: None }
}

fn verified_subject() -> VerifiedSubjectInput {
    VerifiedSubjectInput {
        sub: "alice@example.com".to_string(),
        exp: 180,
        prior_act: None,
        auth_time: Some(90),
        acr: Some("urn:example:acr".to_string()),
        amr: vec!["pwd".to_string(), "mfa".to_string()],
    }
}

#[test]
fn delegation_issuance_plan_builds_payload_and_actor_replay_record() {
    let plan_result = delegation_issuance_plan(DelegationIssuanceInput {
        issuer: "https://sts.example.com".to_string(),
        subject: verified_subject(),
        actor: VerifiedActorInput {
            iss: "chat-mcp".to_string(),
            sub: "chat-mcp".to_string(),
            exp: 150,
            jti: "actor-jti".to_string(),
        },
        authenticated_client_sub: Some("oauth-client".to_string()),
        audience: "api://target".to_string(),
        scope: "read".to_string(),
        issued_at: 100,
        scoped_token_ttl: 60,
        issued_jti: "issued-jti".to_string(),
        cnf_jkt: Some("holder-thumbprint".to_string()),
        signing_decision: test_signing_decision(),
    });
    assert!(plan_result.is_ok(), "valid delegation plan should build: {plan_result:?}");
    let Ok(plan) = plan_result else {
        return;
    };

    assert_eq!(plan.expires_in, 50);
    assert_eq!(plan.scope, "read");
    assert_eq!(plan.signing_decision, test_signing_decision());
    assert_eq!(plan.payload.sub, "alice@example.com");
    assert_eq!(plan.payload.aud, "api://target");
    assert_eq!(plan.payload.client_id, "oauth-client");
    assert_eq!(plan.payload.act.as_ref().map(|act| act.sub.as_str()), Some("chat-mcp"));
    assert_eq!(plan.payload.cnf_jkt.as_deref(), Some("holder-thumbprint"));
    assert_eq!(plan.payload.auth_time, Some(90));
    assert_eq!(plan.payload.acr.as_deref(), Some("urn:example:acr"));
    assert_eq!(plan.payload.amr, vec!["pwd".to_string(), "mfa".to_string()]);
    assert_eq!(
        plan.replay_records,
        vec![ReplayRecord {
            key: actor_assertion_replay_key("chat-mcp", "chat-mcp", "actor-jti"),
            expires_at: 150,
        }]
    );
}

#[test]
fn token_exchange_response_builds_wire_body_from_signed_plan() {
    let plan = IssuancePlan {
        payload: issued_token_payload(IssuedTokenPayloadInput {
            issuer: "https://sts.example.com".to_string(),
            subject: "alice@example.com".to_string(),
            audience: "api://target".to_string(),
            scope: "read".to_string(),
            issued_at: 100,
            expires_at: 150,
            jti: "issued-jti".to_string(),
            client_id: "oauth-client".to_string(),
            act: None,
            cnf_jkt: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
        }),
        scope: "read".to_string(),
        expires_in: 50,
        signing_decision: test_signing_decision(),
        replay_records: Vec::new(),
    };

    let response = token_exchange_response("signed.jwt".to_string(), "Bearer", plan);

    assert_eq!(response.access_token, "signed.jwt");
    assert_eq!(response.issued_token_type, ACCESS_TOKEN_TYPE);
    assert_eq!(response.token_type, "Bearer");
    assert_eq!(response.expires_in, 50);
    assert_eq!(response.scope, "read");
    assert_eq!(response.signing_alg_selected, "RS256");
    assert!(!response.pqc_fallback);
    assert_eq!(response.pqc_fallback_reason, None);
}

#[test]
fn token_exchange_response_carries_safe_pqc_fallback_evidence() {
    let plan = IssuancePlan {
        payload: issued_token_payload(IssuedTokenPayloadInput {
            issuer: "https://sts.example.com".to_string(),
            subject: "alice@example.com".to_string(),
            audience: "api://target".to_string(),
            scope: "read".to_string(),
            issued_at: 100,
            expires_at: 150,
            jti: "issued-jti".to_string(),
            client_id: "oauth-client".to_string(),
            act: None,
            cnf_jkt: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
        }),
        scope: "read".to_string(),
        expires_in: 50,
        signing_decision: SigningDecision {
            alg: "RS256".to_string(),
            pqc_fallback: true,
            pqc_fallback_reason: Some("pqc_preferred_non_pqc_allowed"),
        },
        replay_records: Vec::new(),
    };

    let response = token_exchange_response("signed.jwt".to_string(), "DPoP", plan);

    assert_eq!(response.token_type, "DPoP");
    assert_eq!(response.signing_alg_selected, "RS256");
    assert!(response.pqc_fallback);
    assert_eq!(response.pqc_fallback_reason.as_deref(), Some("pqc_preferred_non_pqc_allowed"));
}

#[test]
fn delegation_issuance_plan_rejects_missing_actor_jti_before_replay_side_effect() {
    let error = delegation_issuance_plan(DelegationIssuanceInput {
        issuer: "https://sts.example.com".to_string(),
        subject: verified_subject(),
        actor: VerifiedActorInput {
            iss: "chat-mcp".to_string(),
            sub: "chat-mcp".to_string(),
            exp: 150,
            jti: " ".to_string(),
        },
        authenticated_client_sub: None,
        audience: "api://target".to_string(),
        scope: "read".to_string(),
        issued_at: 100,
        scoped_token_ttl: 60,
        issued_jti: "issued-jti".to_string(),
        cnf_jkt: None,
        signing_decision: test_signing_decision(),
    })
    .expect_err("empty actor jti must fail");

    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(error.description(), "actor_token jti must be a non-empty string");
}

#[test]
fn impersonation_issuance_plan_omits_act_and_replay_records() {
    let plan_result = impersonation_issuance_plan(ImpersonationIssuanceInput {
        issuer: "https://sts.example.com".to_string(),
        subject: verified_subject(),
        client_sub: "service-client".to_string(),
        client_exp: 140,
        audience: "api://target".to_string(),
        scope: "read".to_string(),
        issued_at: 100,
        scoped_token_ttl: 60,
        issued_jti: "issued-jti".to_string(),
        cnf_jkt: None,
        signing_decision: test_signing_decision(),
    });
    assert!(plan_result.is_ok(), "valid impersonation plan should build: {plan_result:?}");
    let Ok(plan) = plan_result else {
        return;
    };

    assert_eq!(plan.expires_in, 40);
    assert_eq!(plan.payload.client_id, "service-client");
    assert!(plan.payload.act.is_none());
    assert!(plan.replay_records.is_empty());
}

#[test]
fn verified_exchange_issuance_plan_delegation_preserves_actor_and_replay_plan() {
    let plan_result = verified_exchange_issuance_plan(VerifiedExchangeIssuanceInput {
        issuer: "https://sts.example.com".to_string(),
        subject: verified_subject(),
        actor: VerifiedExchangeActor::Delegation {
            actor: VerifiedActorInput {
                iss: "https://gateway.example.com/actors".to_string(),
                sub: "agentgateway".to_string(),
                exp: 150,
                jti: "actor-jti".to_string(),
            },
            authenticated_client_sub: Some("oauth-client".to_string()),
        },
        audience: "api://target".to_string(),
        scope: "read".to_string(),
        issued_at: 100,
        scoped_token_ttl: 60,
        issued_jti: "issued-jti".to_string(),
        cnf_jkt: Some("holder-thumbprint".to_string()),
        signing_decision: test_signing_decision(),
    });
    assert!(plan_result.is_ok(), "valid verified delegation plan should build: {plan_result:?}");
    let Ok(plan) = plan_result else {
        return;
    };

    assert_eq!(plan.expires_in, 50);
    assert_eq!(plan.payload.sub, "alice@example.com");
    assert_eq!(plan.payload.aud, "api://target");
    assert_eq!(plan.payload.scope, "read");
    assert_eq!(plan.payload.client_id, "oauth-client");
    assert_eq!(plan.payload.act.as_ref().map(|act| act.sub.as_str()), Some("agentgateway"));
    assert_eq!(plan.payload.cnf_jkt.as_deref(), Some("holder-thumbprint"));
    assert_eq!(
        plan.replay_records,
        vec![ReplayRecord {
            key: actor_assertion_replay_key(
                "https://gateway.example.com/actors",
                "agentgateway",
                "actor-jti",
            ),
            expires_at: 150,
        }]
    );
}

#[test]
fn verified_exchange_issuance_plan_impersonation_omits_actor_and_replay_plan() {
    let plan_result = verified_exchange_issuance_plan(VerifiedExchangeIssuanceInput {
        issuer: "https://sts.example.com".to_string(),
        subject: verified_subject(),
        actor: VerifiedExchangeActor::Impersonation {
            client_sub: "service-client".to_string(),
            client_exp: 140,
        },
        audience: "api://target".to_string(),
        scope: "read".to_string(),
        issued_at: 100,
        scoped_token_ttl: 60,
        issued_jti: "issued-jti".to_string(),
        cnf_jkt: None,
        signing_decision: test_signing_decision(),
    });
    assert!(plan_result.is_ok(), "valid verified impersonation plan should build: {plan_result:?}");
    let Ok(plan) = plan_result else {
        return;
    };

    assert_eq!(plan.expires_in, 40);
    assert_eq!(plan.payload.sub, "alice@example.com");
    assert_eq!(plan.payload.client_id, "service-client");
    assert!(plan.payload.act.is_none());
    assert!(plan.payload.cnf_jkt.is_none());
    assert!(plan.replay_records.is_empty());
}

#[test]
fn verified_exchange_issuance_plan_rejects_delegation_without_actor_jti() {
    let error = verified_exchange_issuance_plan(VerifiedExchangeIssuanceInput {
        issuer: "https://sts.example.com".to_string(),
        subject: verified_subject(),
        actor: VerifiedExchangeActor::Delegation {
            actor: VerifiedActorInput {
                iss: "https://gateway.example.com/actors".to_string(),
                sub: "agentgateway".to_string(),
                exp: 150,
                jti: String::new(),
            },
            authenticated_client_sub: None,
        },
        audience: "api://target".to_string(),
        scope: "read".to_string(),
        issued_at: 100,
        scoped_token_ttl: 60,
        issued_jti: "issued-jti".to_string(),
        cnf_jkt: None,
        signing_decision: test_signing_decision(),
    })
    .expect_err("verified delegation plan must reject missing actor jti");

    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(error.description(), "actor_token jti must be a non-empty string");
}

#[test]
fn usable_issued_lifetime_rejects_exhausted_input_lifetime() {
    let error = usable_issued_lifetime(100, 100).expect_err("zero lifetime must fail");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(error.description(), "issued token lifetime exhausted by input token expiry");
    assert_eq!(usable_issued_lifetime(130, 100), Ok(30));
}

#[test]
fn assertion_audience_candidates_preserve_issuer_and_endpoint() {
    assert_eq!(
        assertion_audience_candidates("https://sts.example.com", "https://sts.example.com/token",),
        vec!["https://sts.example.com".to_string(), "https://sts.example.com/token".to_string()]
    );
}

#[test]
fn actor_assertion_replay_key_namespaces_issuer_subject_and_jti() {
    let key = actor_assertion_replay_key(
        "https://agentgateway.example.com/actors",
        "chat-mcp",
        "actor-jti-1",
    );
    assert!(key.starts_with("act:v1:"));
    assert_eq!(key.len(), "act:v1:".len() + 64);
    assert_ne!(
        actor_assertion_replay_key("https://gateway-a.example/actors", "chat-mcp", "actor-jti-1"),
        actor_assertion_replay_key("https://gateway-b.example/actors", "chat-mcp", "actor-jti-1")
    );
}

#[test]
fn actor_assertion_replay_key_is_collision_safe_for_delimiters() {
    assert_ne!(
        actor_assertion_replay_key("a:b", "c", "d"),
        actor_assertion_replay_key("a", "b:c", "d")
    );
    assert_ne!(
        actor_assertion_replay_key("a", "b:c", "d"),
        actor_assertion_replay_key("a", "b", "c:d")
    );
}

#[test]
fn client_assertion_replay_key_is_bounded_and_collision_safe_for_delimiters() {
    let key = client_assertion_replay_key("client-a", "jti-1");
    assert!(key.starts_with("ca:v1:"));
    assert_eq!(key.len(), "ca:v1:".len() + 64);
    assert_ne!(key, client_assertion_replay_key("client-b", "jti-1"));
    assert_ne!(
        client_assertion_replay_key("client:a", "jti"),
        client_assertion_replay_key("client", "a:jti")
    );
}

#[test]
fn sts_endpoints_preserve_path_bearing_issuer() {
    let endpoints = StsEndpoints::for_issuer("https://sts.example.com/tenant1/");
    assert!(endpoints.is_ok(), "valid absolute issuer should derive endpoints: {endpoints:?}");
    let Ok(endpoints) = endpoints else {
        return;
    };

    assert_eq!(endpoints.token_endpoint, "https://sts.example.com/tenant1/token");
    assert_eq!(endpoints.jwks_uri, "https://sts.example.com/tenant1/jwks");
    assert_eq!(endpoints.introspection_endpoint, "https://sts.example.com/tenant1/introspect");
    assert_eq!(endpoints.revocation_endpoint, "https://sts.example.com/tenant1/revoke");
}

#[test]
fn sts_endpoints_reject_missing_or_relative_issuer() {
    let missing = StsEndpoints::for_issuer(" ").expect_err("missing issuer must fail");
    assert_eq!(missing.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(missing.description(), "issuer must not be empty");

    let relative = StsEndpoints::for_issuer("/tenant1").expect_err("relative issuer must fail");
    assert_eq!(relative.kind(), ExchangeErrorKind::InvalidRequest);
    assert!(relative.description().starts_with("issuer must be an absolute URL:"));
}

#[test]
fn sts_endpoints_enforce_runtime_issuer_safety_rules() {
    let loopback = StsEndpoints::for_issuer("http://127.0.0.1:8080/tenant1");
    assert!(loopback.is_ok(), "loopback http issuer should be accepted: {loopback:?}");

    let public_http = StsEndpoints::for_issuer("http://sts.example.com/tenant1")
        .expect_err("public http issuer must fail");
    assert_eq!(public_http.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(
        public_http.description(),
        "issuer must use https, except http is allowed for loopback local development"
    );

    let query = StsEndpoints::for_issuer("https://sts.example.com/tenant1?debug=true")
        .expect_err("issuer query must fail");
    assert_eq!(query.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(query.description(), "issuer must not contain a query or fragment component");
}

#[test]
fn exchange_planner_builder_requires_explicit_production_values() {
    let error = ExchangePlanner::builder().build().expect_err("empty builder must fail");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(error.description(), "max_token_len is required");
}

#[test]
fn exchange_planner_rejects_empty_target_policy() {
    let error = ExchangePlanner::builder()
        .max_token_len(128)
        .token_exchange_mode(ConfiguredExchangeMode::Both)
        .target_policy(TargetPolicy::empty())
        .signer_alg("RS256")
        .pqc_preferred(false)
        .pqc_preferred_algs(Vec::<String>::new())
        .allow_non_pqc(true)
        .subject_scope_bound_required(true)
        .build()
        .expect_err("empty target policy must fail closed");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidTarget);
    assert_eq!(error.description(), "target_policy must contain at least one target");
}

#[test]
fn exchange_planner_builds_transport_neutral_exchange_plan() {
    let planner_result = ExchangePlanner::builder()
        .max_token_len(128)
        .token_exchange_mode(ConfiguredExchangeMode::Both)
        .target_policy(target_policy())
        .signer_alg("RS256")
        .pqc_preferred(false)
        .pqc_preferred_algs(Vec::<String>::new())
        .allow_non_pqc(true)
        .subject_scope_bound_required(true)
        .build();
    assert!(planner_result.is_ok(), "planner config should be valid: {planner_result:?}");
    let Ok(planner) = planner_result else {
        return;
    };

    let plan_result = planner.plan(
        &valid_request(),
        SubjectScope { scope: Some("read write"), scp: None },
        false,
    );
    assert!(plan_result.is_ok(), "valid request should plan: {plan_result:?}");
    let Ok(plan) = plan_result else {
        return;
    };

    assert_eq!(plan.mode, EffectiveExchangeMode::Delegation);
    assert_eq!(plan.target, "api://target");
    assert_eq!(plan.scope, "read");
    assert_eq!(
        plan.signing_decision,
        SigningDecision {
            alg: "RS256".to_string(),
            pqc_fallback: false,
            pqc_fallback_reason: None,
        }
    );
}

#[test]
fn validate_impersonation_policy_accepts_authorized_client_target_subject() {
    assert_eq!(
        validate_impersonation_policy(
            &impersonation_policy(),
            "client-a",
            "api://target",
            "alice@example.com",
        ),
        Ok(())
    );
}

#[test]
fn validate_impersonation_policy_rejects_unknown_client_as_invalid_request() {
    let error = validate_impersonation_policy(
        &impersonation_policy(),
        "client-b",
        "api://target",
        "alice@example.com",
    )
    .expect_err("unknown impersonation client must fail");

    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(error.description(), "impersonation not authorized for client \"client-b\"");
}

#[test]
fn validate_impersonation_policy_rejects_wrong_target_as_invalid_target() {
    let error = validate_impersonation_policy(
        &impersonation_policy(),
        "client-a",
        "api://other",
        "alice@example.com",
    )
    .expect_err("wrong impersonation target must fail");

    assert_eq!(error.kind(), ExchangeErrorKind::InvalidTarget);
    assert_eq!(
        error.description(),
        "impersonation to \"api://other\" not authorized for client \"client-a\""
    );
}

#[test]
fn validate_impersonation_policy_rejects_wrong_subject_as_invalid_request() {
    let error = validate_impersonation_policy(
        &impersonation_policy(),
        "client-a",
        "api://target",
        "bob@example.com",
    )
    .expect_err("wrong impersonation subject must fail");

    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(
        error.description(),
        "impersonation of subject \"bob@example.com\" not authorized for client \"client-a\""
    );
}

#[test]
fn validate_actor_identity_accepts_self_issued_actor() {
    let actor_ids = BTreeSet::from(["chat-mcp".to_string()]);
    let trusted = BTreeMap::new();

    assert_eq!(validate_actor_identity(&actor_ids, &trusted, "chat-mcp", "chat-mcp"), Ok(()));
}

#[test]
fn validate_actor_identity_accepts_trusted_gateway_actor_subject() {
    let actor_ids = BTreeSet::from(["chat-mcp".to_string()]);
    let trusted = BTreeMap::from([(
        "https://gateway.example/actors".to_string(),
        TrustedActorIssuer {
            issuer: "https://gateway.example/actors".to_string(),
            allowed_actor_subjects: BTreeSet::from(["chat-mcp".to_string()]),
            allowed_kids: BTreeSet::from(["gateway-key-1".to_string()]),
            require_subject_binding: true,
        },
    )]);

    assert_eq!(
        validate_actor_identity(&actor_ids, &trusted, "https://gateway.example/actors", "chat-mcp",),
        Ok(())
    );
}

#[test]
fn validate_actor_identity_rejects_untrusted_issuer_with_different_subject() {
    let actor_ids = BTreeSet::from(["chat-mcp".to_string()]);
    let trusted = BTreeMap::new();

    let error =
        validate_actor_identity(&actor_ids, &trusted, "https://gateway.example/actors", "chat-mcp")
            .expect_err("untrusted gateway actor issuer must fail");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(error.description(), "actor_token iss and sub must match");
}

#[test]
fn validate_target_actor_binding_rejects_unlisted_actor() {
    let mut policy = target_policy();
    assert!(policy.targets.contains_key("api://target"));
    if let Some(target) = policy.targets.get_mut("api://target") {
        target.allowed_actors = BTreeSet::from(["servicenow-mcp".to_string()]);
    }

    let error = validate_target_actor_binding(&policy, "api://target", "chat-mcp")
        .expect_err("unlisted actor must fail target binding");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidTarget);
    assert_eq!(
        error.description(),
        "actor \"chat-mcp\" is not authorized for target \"api://target\""
    );
}

#[test]
fn validate_target_client_binding_rejects_unlisted_client() {
    let mut policy = target_policy();
    assert!(policy.targets.contains_key("api://target"));
    if let Some(target) = policy.targets.get_mut("api://target") {
        target.allowed_clients = BTreeSet::from(["agentgateway".to_string()]);
    }

    let error = validate_target_client_binding(&policy, "api://target", Some("other-client"))
        .expect_err("unlisted client must fail target binding");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidTarget);
    assert_eq!(
        error.description(),
        "client \"other-client\" is not authorized for target \"api://target\""
    );
}

#[test]
fn validate_may_act_accepts_matching_actor_subject_and_issuer() {
    let may_act = serde_json::json!({
        "iss": "https://gateway.example/actors",
        "sub": "chat-mcp",
    });

    assert_eq!(
        validate_may_act(Some(&may_act), "https://gateway.example/actors", "chat-mcp"),
        Ok(())
    );
}

#[test]
fn validate_may_act_rejects_wrong_actor_subject() {
    let may_act = serde_json::json!({ "sub": "servicenow-mcp" });

    let error = validate_may_act(Some(&may_act), "chat-mcp", "chat-mcp")
        .expect_err("may_act subject mismatch must fail");
    assert_eq!(error.kind(), ExchangeErrorKind::InvalidRequest);
    assert_eq!(error.description(), "may_act does not authorize this actor");
}
