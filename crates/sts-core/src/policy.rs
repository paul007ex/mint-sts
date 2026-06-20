use std::fmt;

/// The token-exchange grant type URN.
pub const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// RFC 8693 access-token type URN.
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

/// RFC 8693 JWT token type URN.
pub const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";

/// The delegation marker that rides inside a minted token.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ActClaim {
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<ActClaim>>,
}

/// Failure categories that the Rust port must keep stable at the boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreErrorKind {
    InvalidRequest,
    InvalidClient,
    InvalidTarget,
    InvalidScope,
}

impl fmt::Display for CoreErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidTarget => "invalid_target",
            Self::InvalidScope => "invalid_scope",
        };
        f.write_str(code)
    }
}

/// Core error with a stable OAuth error code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreError {
    pub kind: CoreErrorKind,
    pub message: String,
}

impl CoreError {
    pub fn new(kind: CoreErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for CoreError {}

/// Resolve the target audience from `audience` / `resource`.
pub fn resolve_target(audience: Option<&str>, resource: Option<&str>) -> Result<String, CoreError> {
    match (audience, resource) {
        (Some(aud), None) => validate_target_value(aud),
        (None, Some(res)) => validate_resource_value(res),
        (Some(aud), Some(res)) => {
            let aud = validate_target_value(aud)?;
            let res = validate_resource_value(res)?;
            if aud == res {
                Ok(aud)
            } else {
                Err(CoreError::new(
                    CoreErrorKind::InvalidTarget,
                    "audience and resource must agree when both are present",
                ))
            }
        }
        (None, None) => {
            Err(CoreError::new(CoreErrorKind::InvalidTarget, "no target audience supplied"))
        }
    }
}

/// Downscope a requested scope against target and subject limits.
pub fn downscope(
    requested: Option<&str>,
    target_allowed: &str,
    subject_scopes: Option<&str>,
    subject_scope_bound_required: bool,
) -> Result<String, CoreError> {
    let target_allowed = split_scopes(Some(target_allowed));
    let mut result = match requested {
        None => target_allowed.clone(),
        Some(value) => {
            let requested = split_scopes(Some(value));
            intersect_scopes(&requested, &target_allowed)
        }
    };

    if let Some(subject) = subject_scopes {
        let subject_scopes = split_scopes(Some(subject));
        let subject_target_intersection = intersect_scopes(&target_allowed, &subject_scopes);
        if subject_scope_bound_required || !subject_target_intersection.is_empty() {
            result = intersect_scopes(&result, &subject_target_intersection);
        }
    }

    if result.is_empty() {
        return Err(CoreError::new(
            CoreErrorKind::InvalidScope,
            "no scopes remain after downscoping",
        ));
    }

    Ok(join_scopes(&result))
}

/// Build the RFC 8693 `act` claim.
pub fn build_act(actor_sub: impl Into<String>, prior_act: Option<ActClaim>) -> ActClaim {
    ActClaim { sub: actor_sub.into(), iss: None, act: prior_act.map(Box::new) }
}

/// Build the minted payload while preserving the contract shape.
#[allow(clippy::too_many_arguments)]
pub fn build_scoped_payload(
    iss: impl Into<String>,
    sub: impl Into<String>,
    aud: impl Into<String>,
    scope: impl Into<String>,
    iat: i64,
    exp: i64,
    jti: impl Into<String>,
    client_id: impl Into<String>,
    act: Option<ActClaim>,
    cnf_jkt: Option<String>,
) -> crate::MintedClaims {
    crate::MintedClaims {
        iss: iss.into(),
        sub: sub.into(),
        aud: aud.into(),
        scope: scope.into(),
        iat,
        exp,
        jti: jti.into(),
        client_id: client_id.into(),
        act,
        cnf_jkt,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
    }
}

fn validate_target_value(value: &str) -> Result<String, CoreError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(CoreError::new(CoreErrorKind::InvalidTarget, "target must not be empty"));
    }
    Ok(trimmed.to_string())
}

fn validate_resource_value(value: &str) -> Result<String, CoreError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(CoreError::new(CoreErrorKind::InvalidTarget, "resource must not be empty"));
    }
    if !trimmed.contains("://") || trimmed.starts_with('/') {
        return Err(CoreError::new(
            CoreErrorKind::InvalidTarget,
            "resource must be an absolute URI",
        ));
    }
    if trimmed.contains('#') {
        return Err(CoreError::new(
            CoreErrorKind::InvalidTarget,
            "resource must not contain a fragment",
        ));
    }
    Ok(trimmed.to_string())
}

fn split_scopes(input: Option<&str>) -> Vec<String> {
    input
        .unwrap_or("")
        .split_whitespace()
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .collect()
}

fn intersect_scopes(left: &[String], right: &[String]) -> Vec<String> {
    left.iter().filter(|scope| right.iter().any(|candidate| candidate == *scope)).cloned().collect()
}

fn join_scopes(scopes: &[String]) -> String {
    scopes.join(" ")
}
