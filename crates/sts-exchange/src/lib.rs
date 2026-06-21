#![forbid(unsafe_code)]

//! Transport-neutral RFC 8693 token-exchange orchestration.
//!
//! This crate is the protocol boundary beneath `sts-http`. Early slices own only
//! request validation and mode selection; signing, replay, DPoP, and claim
//! issuance stay in their current crates until moved behind this boundary.

use std::fmt;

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

fn is_supported_input_token_type(value: &str) -> bool {
    matches!(value, ACCESS_TOKEN_TYPE | JWT_TOKEN_TYPE)
}

fn is_supported_requested_token_type(value: &str) -> bool {
    value == ACCESS_TOKEN_TYPE
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
