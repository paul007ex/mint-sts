#![forbid(unsafe_code)]

//! Transport-neutral RFC 8693 token-exchange orchestration.
//!
//! This crate is the protocol boundary beneath `sts-http`. It owns
//! request-shape validation, mode selection, target/scope policy, and
//! signing-policy decisions. Signing execution, replay, DPoP, and claim issuance
//! stay in their owning crates until moved behind this boundary.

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
