#![forbid(unsafe_code)]

//! Transport-neutral RFC 8693 token-exchange orchestration.
//!
//! This crate is the protocol boundary beneath `sts-http`. It owns
//! request-shape validation, mode selection, target/scope policy, and
//! signing-policy decisions. Signing execution, replay, DPoP, and claim issuance
//! stay in their owning crates until moved behind this boundary.
//!
//! Non-HTTP callers can build an [`ExchangePlanner`] directly instead of
//! constructing Axum state or reading environment variables:
//!
//! ```no_run
//! use std::collections::{BTreeMap, BTreeSet};
//! use sts_config::{TargetPolicy, TargetPolicyEntry};
//! use sts_core::{ACCESS_TOKEN_TYPE, ExchangeRequest, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE};
//! use sts_exchange::{ConfiguredExchangeMode, ExchangePlanner, SubjectScope};
//!
//! let mut targets = BTreeMap::new();
//! targets.insert(
//!     "api://orders".to_string(),
//!     TargetPolicyEntry {
//!         allowed_scopes: BTreeSet::from(["orders.read".to_string()]),
//!         default_scopes: BTreeSet::from(["orders.read".to_string()]),
//!         allowed_actors: BTreeSet::from(["agentgateway".to_string()]),
//!         allowed_clients: BTreeSet::from(["agentgateway".to_string()]),
//!         accepted_token_signing_algs: BTreeSet::from(["RS256".to_string()]),
//!         pqc_required: false,
//!         require_dpop: false,
//!     },
//! );
//!
//! let planner = ExchangePlanner::builder()
//!     .max_token_len(8192)
//!     .token_exchange_mode(ConfiguredExchangeMode::Delegation)
//!     .target_policy(TargetPolicy { targets })
//!     .signer_alg("RS256")
//!     .pqc_preferred(false)
//!     .pqc_preferred_algs(Vec::<String>::new())
//!     .allow_non_pqc(true)
//!     .subject_scope_bound_required(true)
//!     .build()?;
//!
//! let request = ExchangeRequest {
//!     grant_type: TOKEN_EXCHANGE_GRANT_TYPE.to_string(),
//!     subject_token: "subject-access-token".to_string(),
//!     subject_token_type: ACCESS_TOKEN_TYPE.to_string(),
//!     actor_token: Some("actor-assertion".to_string()),
//!     actor_token_type: Some(JWT_TOKEN_TYPE.to_string()),
//!     audience: Some("api://orders".to_string()),
//!     scope: Some("orders.read".to_string()),
//!     ..ExchangeRequest::default()
//! };
//!
//! let plan = planner.plan(
//!     &request,
//!     SubjectScope { scope: Some("orders.read profile"), scp: None },
//!     false,
//! )?;
//! assert_eq!(plan.target, "api://orders");
//! assert_eq!(plan.scope, "orders.read");
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! The planner is intentionally side-effect free. A library consumer still owns
//! subject/actor/client verification, replay writes, DPoP proof handling, JOSE
//! signing execution, and audit/metrics emission through the appropriate crates.

mod authorization;
mod endpoints;
mod error;
mod issuance;
mod mode;
mod planner;
mod policy;
mod request;

pub use authorization::{
    validate_actor_identity, validate_impersonation_policy, validate_may_act,
    validate_target_actor_binding, validate_target_client_binding,
};
pub use endpoints::StsEndpoints;
pub use error::{ExchangeError, ExchangeErrorKind};
pub use issuance::{
    DelegationIssuanceInput, ImpersonationIssuanceInput, IssuancePlan, IssuedTokenPayloadInput,
    ReplayRecord, TokenExchangeResponse, VerifiedActorInput, VerifiedExchangeActor,
    VerifiedExchangeIssuanceInput, VerifiedSubjectInput, actor_assertion_replay_key,
    assertion_audience_candidates, client_assertion_replay_key, configured_exchange_mode,
    delegation_client_id, delegation_issuance_plan, impersonation_issuance_plan, issued_token_exp,
    issued_token_payload, token_exchange_response, usable_issued_lifetime,
    verified_exchange_issuance_plan,
};
pub use mode::{ConfiguredExchangeMode, EffectiveExchangeMode, effective_exchange_mode};
pub use planner::{
    ExchangePlan, ExchangePlanner, ExchangePlannerBuilder, ExchangePlannerConfig, SubjectScope,
};
pub use policy::{
    SigningDecision, resolve_scope_for_request, resolve_target_for_request,
    signing_decision_for_target,
};
pub use request::validate_request_params;

#[cfg(test)]
mod tests;
