use super::*;
use tracing::warn;

/// OAuth-shaped HTTP error rendered at the transport boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError {
    pub(crate) status: StatusCode,
    pub(crate) error: Option<&'static str>,
    pub(crate) description: String,
    pub(crate) retry_after: Option<&'static str>,
    pub(crate) www_authenticate: Option<String>,
}

impl HttpError {
    pub(crate) fn oauth(
        status: StatusCode,
        error: &'static str,
        description: impl Into<String>,
    ) -> Self {
        Self {
            status,
            error: Some(error),
            description: description.into(),
            retry_after: None,
            www_authenticate: None,
        }
    }

    pub(crate) fn invalid_request(description: impl Into<String>) -> Self {
        Self::oauth(StatusCode::BAD_REQUEST, "invalid_request", description)
    }

    pub(crate) fn invalid_client(description: impl Into<String>) -> Self {
        let reason = description.into();
        warn!(reason = %reason, "client authentication failed");
        Self::oauth(StatusCode::UNAUTHORIZED, "invalid_client", "client authentication failed")
    }

    pub(crate) fn invalid_client_auth_failed(description: impl Into<String>) -> Self {
        Self::invalid_client(description)
    }

    pub(crate) fn unsupported_authorization_client_auth(challenge: &str) -> Self {
        warn!("authorization-header client authentication is unsupported");
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: Some("invalid_client"),
            description: "client authentication failed".to_string(),
            retry_after: None,
            www_authenticate: Some(challenge.to_string()),
        }
    }

    pub(crate) fn invalid_target(description: impl Into<String>) -> Self {
        Self::oauth(StatusCode::BAD_REQUEST, "invalid_target", description)
    }

    pub(crate) fn invalid_scope(description: impl Into<String>) -> Self {
        Self::oauth(StatusCode::BAD_REQUEST, "invalid_scope", description)
    }

    pub(crate) fn invalid_grant(description: impl Into<String>) -> Self {
        Self::oauth(StatusCode::BAD_REQUEST, "invalid_grant", description)
    }

    pub(crate) fn unsupported_grant_type(description: impl Into<String>) -> Self {
        Self::oauth(StatusCode::BAD_REQUEST, "unsupported_grant_type", description)
    }

    pub(crate) fn invalid_dpop_proof(description: impl Into<String>) -> Self {
        Self::oauth(StatusCode::BAD_REQUEST, "invalid_dpop_proof", description)
    }

    pub(crate) fn service_unavailable(description: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            error: None,
            description: description.into(),
            retry_after: Some("2"),
            www_authenticate: None,
        }
    }

    pub(crate) fn server_error(description: impl Into<String>) -> Self {
        Self::oauth(StatusCode::INTERNAL_SERVER_ERROR, "server_error", description)
    }
}

impl From<ExchangeError> for HttpError {
    fn from(error: ExchangeError) -> Self {
        match error.kind() {
            ExchangeErrorKind::InvalidRequest => Self::invalid_request(error.description()),
            ExchangeErrorKind::InvalidClient => Self::invalid_client(error.description()),
            ExchangeErrorKind::InvalidTarget => Self::invalid_target(error.description()),
            ExchangeErrorKind::InvalidScope => Self::invalid_scope(error.description()),
            ExchangeErrorKind::UnsupportedGrantType => {
                Self::unsupported_grant_type(error.description())
            }
        }
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(error) = self.error {
            write!(f, "{}: {}", error, self.description)
        } else {
            f.write_str(&self.description)
        }
    }
}

impl std::error::Error for HttpError {}

impl IntoResponse for HttpError {
    fn into_response(self) -> Response {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
        if let Some(retry_after) = self.retry_after {
            headers.insert("retry-after", HeaderValue::from_static(retry_after));
        }
        if let Some(challenge) = self.www_authenticate
            && let Ok(value) = HeaderValue::from_str(&challenge)
        {
            headers.insert(WWW_AUTHENTICATE, value);
        }
        let body = match self.error {
            Some(error) => serde_json::json!({
                "error": error,
                "error_description": self.description,
            }),
            None => serde_json::json!({
                "error_description": self.description,
            }),
        };
        (self.status, headers, Json(body)).into_response()
    }
}
