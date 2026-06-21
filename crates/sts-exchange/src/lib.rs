#![forbid(unsafe_code)]

//! Transport-neutral RFC 8693 token-exchange orchestration.
//!
//! This crate is the protocol boundary beneath `sts-http`. Early slices own only
//! request validation and mode selection; signing, replay, DPoP, and claim
//! issuance stay in their current crates until moved behind this boundary.

use std::collections::BTreeSet;
use std::fmt;

use sts_config::TargetPolicy;
use sts_core::{ACCESS_TOKEN_TYPE, ExchangeRequest, JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfiguredExchangeMode {
    Delegation,
    Impersonation,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveExchangeMode {
    Delegation,
    Impersonation,
}

impl EffectiveExchangeMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Delegation => "delegation",
            Self::Impersonation => "impersonation",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeErrorKind {
    InvalidRequest,
    InvalidClient,
    InvalidTarget,
    InvalidScope,
    UnsupportedGrantType,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeError {
    kind: ExchangeErrorKind,
    description: String,
}

impl ExchangeError {
    pub fn invalid_request(description: impl Into<String>) -> Self {
        Self { kind: ExchangeErrorKind::InvalidRequest, description: description.into() }
    }

    pub fn invalid_client(description: impl Into<String>) -> Self {
        Self { kind: ExchangeErrorKind::InvalidClient, description: description.into() }
    }

    pub fn invalid_target(description: impl Into<String>) -> Self {
        Self { kind: ExchangeErrorKind::InvalidTarget, description: description.into() }
    }

    pub fn invalid_scope(description: impl Into<String>) -> Self {
        Self { kind: ExchangeErrorKind::InvalidScope, description: description.into() }
    }

    pub fn unsupported_grant_type(description: impl Into<String>) -> Self {
        Self { kind: ExchangeErrorKind::UnsupportedGrantType, description: description.into() }
    }

    pub fn kind(&self) -> ExchangeErrorKind {
        self.kind
    }

    pub fn description(&self) -> &str {
        &self.description
    }
}

impl fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.description)
    }
}

impl std::error::Error for ExchangeError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningDecision {
    pub alg: String,
    pub pqc_fallback: bool,
    pub pqc_fallback_reason: Option<&'static str>,
}

/// Resolve RFC 8693 delegation versus impersonation before caller authentication.
///
/// In `Both`, request shape is the dispatch signal: an `actor_token` selects
/// delegation, and its absence selects the private_key_jwt impersonation path.
pub fn effective_exchange_mode(
    configured_mode: ConfiguredExchangeMode,
    request: &ExchangeRequest,
    empty_actor_token_supplied: bool,
) -> EffectiveExchangeMode {
    match configured_mode {
        ConfiguredExchangeMode::Delegation => EffectiveExchangeMode::Delegation,
        ConfiguredExchangeMode::Impersonation => EffectiveExchangeMode::Impersonation,
        ConfiguredExchangeMode::Both => {
            if request.actor_token.is_some() || empty_actor_token_supplied {
                EffectiveExchangeMode::Delegation
            } else {
                EffectiveExchangeMode::Impersonation
            }
        }
    }
}

pub fn validate_request_params(
    request: &ExchangeRequest,
    max_token_len: usize,
) -> Result<(), ExchangeError> {
    if request.grant_type.is_empty() {
        return Err(ExchangeError::invalid_request("grant_type is required"));
    }
    if request.grant_type != TOKEN_EXCHANGE_GRANT_TYPE {
        return Err(ExchangeError::unsupported_grant_type(format!(
            "grant_type must be {TOKEN_EXCHANGE_GRANT_TYPE}"
        )));
    }
    if request.subject_token.is_empty() || request.subject_token_type.is_empty() {
        return Err(ExchangeError::invalid_request(
            "subject_token and subject_token_type are required",
        ));
    }
    if request.subject_token.len() > max_token_len {
        return Err(ExchangeError::invalid_request("subject_token too large"));
    }
    if let Some(actor_token) = &request.actor_token {
        if actor_token.is_empty() {
            return Err(ExchangeError::invalid_request("actor_token must be a non-empty string"));
        }
        if actor_token.len() > max_token_len {
            return Err(ExchangeError::invalid_request("actor_token too large"));
        }
        if request.actor_token_type.as_deref().unwrap_or("").is_empty() {
            return Err(ExchangeError::invalid_request(
                "actor_token_type required when actor_token is present",
            ));
        }
    }
    if request.actor_token_type.is_some() && request.actor_token.is_none() {
        return Err(ExchangeError::invalid_request("actor_token_type present without actor_token"));
    }
    if !is_supported_input_token_type(&request.subject_token_type) {
        return Err(ExchangeError::invalid_request(format!(
            "unsupported subject_token_type {}",
            request.subject_token_type
        )));
    }
    if let Some(actor_type) = &request.actor_token_type
        && !is_supported_input_token_type(actor_type)
    {
        return Err(ExchangeError::invalid_request(format!(
            "unsupported actor_token_type {actor_type}"
        )));
    }
    if let Some(requested_type) = &request.requested_token_type
        && !is_supported_requested_token_type(requested_type)
    {
        return Err(ExchangeError::invalid_request(format!(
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
            return Err(ExchangeError::invalid_request(format!("{field} too large")));
        }
    }
    Ok(())
}

pub fn resolve_target_for_request(
    request: &ExchangeRequest,
    target_policy: &TargetPolicy,
) -> Result<String, ExchangeError> {
    // RFC 8693 §2.2.2 assigns `invalid_target` to both audience and resource
    // target-service errors. Empty audience/resource values are target errors,
    // not generic parse failures.
    if request.audience.as_deref() == Some("") {
        return Err(ExchangeError::invalid_target("audience must not be empty"));
    }
    if request.resource.as_deref() == Some("") {
        return Err(ExchangeError::invalid_target("resource must not be empty"));
    }
    let target = sts_core::resolve_target(request.audience.as_deref(), request.resource.as_deref())
        .map_err(map_core_error)?;
    if target_policy.get(&target).is_none() {
        return Err(unknown_or_forbidden_target());
    }
    Ok(target)
}

pub fn signing_decision_for_target(
    target_policy: &TargetPolicy,
    target: &str,
    signer_alg: &str,
    pqc_preferred: bool,
    pqc_preferred_algs: &[String],
    allow_non_pqc: bool,
) -> Result<SigningDecision, ExchangeError> {
    // The minted-token signing algorithm is selected only from deployment-owned
    // STS/target policy. RFC 8693 form inputs do not negotiate or override it.
    let policy = target_policy.get(target).ok_or_else(unknown_or_forbidden_target)?;
    let alg = signer_alg.to_string();
    let alg_is_pqc = is_pqc_jws_alg(&alg);

    if !policy.accepted_token_signing_algs.is_empty()
        && !policy.accepted_token_signing_algs.contains(&alg)
    {
        return Err(ExchangeError::invalid_target(
            "target does not accept the configured token signing algorithm",
        ));
    }

    if policy.pqc_required && !alg_is_pqc {
        return Err(ExchangeError::invalid_target(
            "target requires PQC token signing but the runtime signer is non-PQC",
        ));
    }

    if pqc_preferred && alg_is_pqc && !pqc_preferred_algs.contains(&alg) {
        return Err(ExchangeError::invalid_target(
            "configured PQC token signing algorithm is not allowed by STS_PQC_PREFERRED_ALGS",
        ));
    }

    if pqc_preferred && !alg_is_pqc {
        if !allow_non_pqc {
            return Err(ExchangeError::invalid_target(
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

pub fn resolve_scope_for_request(
    request: &ExchangeRequest,
    target_policy: &TargetPolicy,
    subject_scope: Option<&str>,
    subject_scp: Option<&serde_json::Value>,
    target: &str,
    subject_scope_bound_required: bool,
) -> Result<String, ExchangeError> {
    let policy = target_policy.get(target).ok_or_else(unknown_or_forbidden_target)?;
    let allowed = join_scopes(&policy.allowed_scopes);
    let default_scope = join_scopes(&policy.default_scopes);
    // RFC 8693 §2.1: `scope` is OPTIONAL. When omitted, fall back through
    // configured default scopes, then the target's allowed scopes.
    let requested_scope = request
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| (!default_scope.is_empty()).then_some(default_scope.as_str()))
        .or_else(|| (!allowed.is_empty()).then_some(allowed.as_str()));
    sts_core::downscope(
        requested_scope,
        &allowed,
        subject_scope_string(subject_scope, subject_scp)?.as_deref(),
        subject_scope_bound_required,
    )
    .map_err(map_core_error)
}

fn is_supported_input_token_type(value: &str) -> bool {
    matches!(value, ACCESS_TOKEN_TYPE | JWT_TOKEN_TYPE)
}

fn is_supported_requested_token_type(value: &str) -> bool {
    value == ACCESS_TOKEN_TYPE
}

fn is_pqc_jws_alg(value: &str) -> bool {
    matches!(value, "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87")
}

fn subject_scope_string(
    subject_scope: Option<&str>,
    subject_scp: Option<&serde_json::Value>,
) -> Result<Option<String>, ExchangeError> {
    let mut scopes = BTreeSet::new();
    if let Some(scope) = subject_scope {
        scopes.extend(scope.split_whitespace().map(ToString::to_string));
    }
    match subject_scp {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(scope)) => {
            scopes.extend(scope.split_whitespace().map(ToString::to_string));
        }
        Some(serde_json::Value::Array(values)) => {
            for value in values {
                let Some(scope) = value.as_str() else {
                    return Err(ExchangeError::invalid_request("malformed scope claim"));
                };
                scopes.extend(scope.split_whitespace().map(ToString::to_string));
            }
        }
        Some(_) => return Err(ExchangeError::invalid_request("malformed scope claim")),
    }
    Ok((!scopes.is_empty()).then(|| join_scopes(&scopes)))
}

fn join_scopes(scopes: &BTreeSet<String>) -> String {
    scopes.iter().cloned().collect::<Vec<_>>().join(" ")
}

fn map_core_error(err: sts_core::CoreError) -> ExchangeError {
    match err.kind {
        sts_core::CoreErrorKind::InvalidRequest => ExchangeError::invalid_request(err.message),
        sts_core::CoreErrorKind::InvalidClient => ExchangeError::invalid_client(err.message),
        sts_core::CoreErrorKind::InvalidTarget => ExchangeError::invalid_target(err.message),
        sts_core::CoreErrorKind::InvalidScope => ExchangeError::invalid_scope(err.message),
    }
}

fn unknown_or_forbidden_target() -> ExchangeError {
    ExchangeError::invalid_target("requested target is unknown or not permitted")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sts_config::{TargetPolicy, TargetPolicyEntry};

    fn target_policy() -> TargetPolicy {
        let mut targets = std::collections::BTreeMap::new();
        targets.insert(
            "api://target".to_string(),
            TargetPolicyEntry {
                allowed_scopes: ["read".to_string(), "write".to_string()].into_iter().collect(),
                default_scopes: ["read".to_string()].into_iter().collect(),
                allowed_actors: BTreeSet::new(),
                allowed_clients: BTreeSet::new(),
                accepted_token_signing_algs: BTreeSet::new(),
                pqc_required: false,
            },
        );
        TargetPolicy { targets }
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

        let error =
            validate_request_params(&request, 128).expect_err("unsupported grant must fail");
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
        )
        .expect("default target scope should be accepted");
        assert_eq!(scope, "read");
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
        )
        .expect("explicit fallback should be observable");
        assert_eq!(decision.alg, "RS256");
        assert!(decision.pqc_fallback);
        assert_eq!(decision.pqc_fallback_reason, Some("pqc_signer_not_selected"));
    }

    #[test]
    fn signing_decision_for_target_rejects_required_pqc_when_signer_is_classical() {
        let mut policy = target_policy();
        policy.targets.get_mut("api://target").expect("target exists").pqc_required = true;

        let error =
            signing_decision_for_target(&policy, "api://target", "RS256", false, &[], false)
                .expect_err("PQC-required target must reject RS256");
        assert_eq!(error.kind(), ExchangeErrorKind::InvalidTarget);
        assert_eq!(
            error.description(),
            "target requires PQC token signing but the runtime signer is non-PQC"
        );
    }
}
