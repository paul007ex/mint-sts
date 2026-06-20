use super::*;

/// RFC 8414 authorization-server metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub introspection_endpoint: String,
    pub revocation_endpoint: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub response_types_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub token_endpoint_auth_signing_alg_values_supported: Vec<String>,
    pub subject_token_signing_alg_values_supported: Vec<String>,
    pub introspection_endpoint_auth_methods_supported: Vec<String>,
    pub introspection_endpoint_auth_signing_alg_values_supported: Vec<String>,
    pub revocation_endpoint_auth_methods_supported: Vec<String>,
    pub revocation_endpoint_auth_signing_alg_values_supported: Vec<String>,
    pub dpop_signing_alg_values_supported: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub protected_resources: Vec<String>,
}

/// RFC 9728 protected resource metadata for STS-protected APIs/resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub authorization_servers: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bearer_methods_supported: Vec<String>,
}

/// OAuth token response for RFC 8693 token exchange.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub issued_token_type: String,
    pub token_type: String,
    pub expires_in: i64,
    pub scope: String,
    /// Safe STS-selected minted-token signing algorithm; not caller-controlled.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signing_alg_selected: String,
    /// True only when explicit policy allowed non-PQC fallback under PQC preference.
    #[serde(default)]
    pub pqc_fallback: bool,
    /// Sanitized fallback reason suitable for logs, metrics, and canaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_fallback_reason: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct TokenForm {
    grant_type: Option<String>,
    subject_token: Option<String>,
    subject_token_type: Option<String>,
    actor_token: Option<String>,
    actor_token_type: Option<String>,
    pub(crate) empty_actor_token_supplied: bool,
    audience: Option<String>,
    resource: Option<String>,
    scope: Option<String>,
    requested_token_type: Option<String>,
    client_id: Option<String>,
    client_assertion: Option<String>,
    client_assertion_type: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct OnlineTokenForm {
    pub(crate) token: Option<String>,
    pub(crate) token_type_hint: Option<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) client_assertion: Option<String>,
    pub(crate) client_assertion_type: Option<String>,
}

impl TokenForm {
    pub(crate) fn into_exchange_request(self) -> ExchangeRequest {
        ExchangeRequest {
            grant_type: self.grant_type.unwrap_or_default(),
            subject_token: self.subject_token.unwrap_or_default(),
            subject_token_type: self.subject_token_type.unwrap_or_default(),
            actor_token: self.actor_token,
            actor_token_type: self.actor_token_type,
            audience: self.audience,
            resource: self.resource,
            scope: self.scope,
            requested_token_type: self.requested_token_type,
            client_id: self.client_id,
            client_assertion: self.client_assertion,
            client_assertion_type: self.client_assertion_type,
        }
    }
}

pub(crate) fn parse_token_form(headers: &HeaderMap, body: &[u8]) -> Result<TokenForm, HttpError> {
    require_form_urlencoded(headers)?;
    reject_authorization_header_client_auth(headers)?;
    let pairs = url::form_urlencoded::parse(body).into_owned().collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    let mut form = TokenForm::default();
    for (key, value) in pairs {
        if !is_recognized_token_form_key(&key) {
            continue;
        }
        if !seen.insert(key.clone()) {
            if matches!(key.as_str(), "audience" | "resource") {
                return Err(HttpError::invalid_target(format!(
                    "multiple {key} values are not supported; send one target"
                )));
            }
            return Err(HttpError::invalid_request(format!(
                "parameter {key:?} is included more than once"
            )));
        }
        assign_token_form_value(&mut form, &key, value);
    }
    Ok(form)
}

fn is_recognized_token_form_key(key: &str) -> bool {
    matches!(
        key,
        "grant_type"
            | "subject_token"
            | "subject_token_type"
            | "actor_token"
            | "actor_token_type"
            | "audience"
            | "resource"
            | "scope"
            | "requested_token_type"
            | "client_id"
            | "client_assertion"
            | "client_assertion_type"
    )
}

pub(crate) fn parse_online_token_form(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<OnlineTokenForm, HttpError> {
    require_form_urlencoded(headers)?;
    reject_authorization_header_client_auth(headers)?;
    let pairs = url::form_urlencoded::parse(body).into_owned().collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    let mut form = OnlineTokenForm::default();
    for (key, value) in pairs {
        if is_online_token_param(&key) && !seen.insert(key.clone()) {
            return Err(HttpError::invalid_request(format!(
                "parameter {key:?} is included more than once"
            )));
        }
        assign_online_token_form_value(&mut form, &key, value);
    }
    Ok(form)
}

fn is_online_token_param(key: &str) -> bool {
    matches!(
        key,
        "token" | "token_type_hint" | "client_id" | "client_assertion" | "client_assertion_type"
    )
}

fn require_form_urlencoded(headers: &HeaderMap) -> Result<(), HttpError> {
    let content_type =
        headers.get(CONTENT_TYPE).and_then(|value| value.to_str().ok()).unwrap_or("");
    let media_type = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if media_type != "application/x-www-form-urlencoded" {
        return Err(HttpError::invalid_request(
            "Content-Type must be application/x-www-form-urlencoded",
        ));
    }
    Ok(())
}

fn reject_authorization_header_client_auth(headers: &HeaderMap) -> Result<(), HttpError> {
    let Some(value) = headers.get(AUTHORIZATION) else {
        return Ok(());
    };
    let authorization = value.to_str().unwrap_or("");
    let scheme = authorization.split_whitespace().next().unwrap_or("Basic");
    let challenge = if scheme.eq_ignore_ascii_case("basic") { "Basic" } else { scheme };
    Err(HttpError::unsupported_authorization_client_auth(
        "Authorization header client authentication is not supported; use private_key_jwt",
        challenge,
    ))
}

fn assign_token_form_value(form: &mut TokenForm, key: &str, value: String) {
    match key {
        "grant_type" => form.grant_type = non_empty_form_value(value),
        "subject_token" => form.subject_token = non_empty_form_value(value),
        "subject_token_type" => form.subject_token_type = non_empty_form_value(value),
        "actor_token" => {
            if value.is_empty() {
                form.empty_actor_token_supplied = true;
                form.actor_token = None;
            } else {
                form.actor_token = Some(value);
            }
        }
        "actor_token_type" => form.actor_token_type = non_empty_form_value(value),
        "audience" => form.audience = non_empty_form_value(value),
        "resource" => form.resource = non_empty_form_value(value),
        "scope" => form.scope = non_empty_form_value(value),
        "requested_token_type" => form.requested_token_type = non_empty_form_value(value),
        "client_id" => form.client_id = non_empty_form_value(value),
        "client_assertion" => form.client_assertion = non_empty_form_value(value),
        "client_assertion_type" => form.client_assertion_type = non_empty_form_value(value),
        _ => {}
    }
}

fn assign_online_token_form_value(form: &mut OnlineTokenForm, key: &str, value: String) {
    match key {
        "token" => form.token = non_empty_form_value(value),
        "token_type_hint" => form.token_type_hint = non_empty_form_value(value),
        "client_id" => form.client_id = non_empty_form_value(value),
        "client_assertion" => form.client_assertion = non_empty_form_value(value),
        "client_assertion_type" => form.client_assertion_type = non_empty_form_value(value),
        _ => {}
    }
}

fn non_empty_form_value(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

pub(crate) fn required_online_token(
    form: &OnlineTokenForm,
    max_token_len: usize,
) -> Result<&str, HttpError> {
    let token = form
        .token
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| HttpError::invalid_request("token is required"))?;
    if token.len() > max_token_len {
        return Err(HttpError::invalid_request("token too large"));
    }
    Ok(token)
}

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
        Self::oauth(StatusCode::UNAUTHORIZED, "invalid_client", description)
    }

    pub(crate) fn unsupported_authorization_client_auth(
        description: impl Into<String>,
        challenge: &str,
    ) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: Some("invalid_client"),
            description: description.into(),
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

/// Liveness: the process is running and the HTTP stack can answer. Cheap, local,
/// no dependency checks — k8s should restart only on a wedged process, not on a
/// transient dependency blip (#207). Always 200 when the event loop is alive.
pub(crate) async fn livez() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

/// Readiness: can this pod actually mint/serve tokens right now? Gates on the
/// signing key being loaded and the published + subject JWKS being non-empty.
/// A pod failing this is pulled from Service endpoints without being killed (#207).
pub(crate) async fn readyz(State(state): State<HttpState>) -> impl IntoResponse {
    let signer_ok = !state.signer.public_jwks().keys.is_empty();
    let published_ok = !state.published_jwks.keys.is_empty();
    let subject_jwks_ok = !state.subject_jwks.keys.is_empty();
    if signer_ok && published_ok && subject_jwks_ok {
        (StatusCode::OK, "ready")
    } else {
        // 503 keeps the pod out of rotation until trust material is present.
        (StatusCode::SERVICE_UNAVAILABLE, "not ready")
    }
}

pub(crate) async fn jwks(State(state): State<HttpState>) -> impl IntoResponse {
    (public_cache_headers(state.config.jwks_cache_max_age), Json(state.published_jwks))
}

pub(crate) async fn openapi() -> impl IntoResponse {
    let mut document: serde_json::Value = serde_json::from_str(CURATED_OPENAPI_JSON)
        .unwrap_or_else(|_| {
            serde_json::json!({
                "openapi": "3.1.0",
                "info": {
                    "title": "qumint-sts",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "paths": {}
            })
        });
    if let Some(info) = document.get_mut("info").and_then(serde_json::Value::as_object_mut) {
        info.insert("version".to_string(), env!("CARGO_PKG_VERSION").into());
    }
    (public_cache_headers(300), Json(document))
}

pub(crate) async fn metrics(State(state): State<HttpState>) -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(METRICS_CONTENT_TYPE));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    (headers, state.metrics.render(state.replay.cache_size()))
}

pub(crate) async fn metadata(State(state): State<HttpState>) -> impl IntoResponse {
    let auth_methods = vec!["private_key_jwt".to_string()];
    let auth_algs = state.config.inbound_assertion_algs.clone();
    let document = AuthorizationServerMetadata {
        issuer: state.config.our_issuer.clone(),
        token_endpoint: state.token_endpoint(),
        jwks_uri: state.jwks_uri(),
        introspection_endpoint: state.introspection_endpoint(),
        revocation_endpoint: state.revocation_endpoint(),
        response_types_supported: Vec::new(),
        grant_types_supported: vec![TOKEN_EXCHANGE_GRANT_TYPE.to_string()],
        token_endpoint_auth_methods_supported: auth_methods.clone(),
        token_endpoint_auth_signing_alg_values_supported: auth_algs.clone(),
        subject_token_signing_alg_values_supported: state.config.subject_token_signing_algs.clone(),
        introspection_endpoint_auth_methods_supported: auth_methods.clone(),
        introspection_endpoint_auth_signing_alg_values_supported: auth_algs.clone(),
        revocation_endpoint_auth_methods_supported: auth_methods,
        revocation_endpoint_auth_signing_alg_values_supported: auth_algs,
        dpop_signing_alg_values_supported: DPOP_SIGNING_ALGS_SUPPORTED
            .iter()
            .map(|alg| (*alg).to_string())
            .collect(),
        protected_resources: vec![state.config.our_issuer.clone()],
    };
    (public_cache_headers(state.config.jwks_cache_max_age), Json(document))
}

/// RFC 9728 bearer challenge for protected-resource business endpoints.
///
/// The STS/AS endpoints keep their own OAuth/client-auth errors; only resource
/// server style paths use `resource_metadata` discovery challenges.
pub(crate) async fn protected_resource_challenge(
    OriginalUri(uri): OriginalUri,
    State(state): State<HttpState>,
) -> Result<Response, HttpError> {
    let resource_metadata = state.resource_metadata_url_for_resource_path(uri.path());
    let challenge = format!(r#"Bearer resource_metadata="{resource_metadata}""#);
    let challenge = HeaderValue::from_str(&challenge).map_err(|_| {
        HttpError::server_error("resource metadata challenge could not be rendered")
    })?;
    let mut headers = token_headers();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(WWW_AUTHENTICATE, challenge);
    Ok((
        StatusCode::UNAUTHORIZED,
        headers,
        Json(serde_json::json!({
            "error": "invalid_token",
            "error_description": "valid bearer token required",
        })),
    )
        .into_response())
}

pub(crate) async fn protected_resource_metadata(
    OriginalUri(uri): OriginalUri,
    State(state): State<HttpState>,
) -> impl IntoResponse {
    let mut scopes = BTreeSet::new();
    for target in state.config.target_policy.targets.values() {
        scopes.extend(target.allowed_scopes.iter().cloned());
    }
    let document = ProtectedResourceMetadata {
        resource: state.resource_identifier_for_metadata_path(uri.path()),
        authorization_servers: vec![state.config.our_issuer.clone()],
        scopes_supported: scopes.into_iter().collect(),
        bearer_methods_supported: vec!["header".to_string()],
    };
    (public_cache_headers(state.config.jwks_cache_max_age), Json(document))
}

pub(crate) async fn method_not_allowed() -> impl IntoResponse {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        token_headers(),
        Json(serde_json::json!({
            "error": "invalid_request",
            "error_description": "method not allowed",
        })),
    )
}

pub(crate) async fn token_method_not_allowed() -> impl IntoResponse {
    let mut headers = token_headers();
    headers.insert(ALLOW, HeaderValue::from_static("POST"));
    (StatusCode::METHOD_NOT_ALLOWED, headers)
}
