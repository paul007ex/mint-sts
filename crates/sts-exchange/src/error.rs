use std::fmt;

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
