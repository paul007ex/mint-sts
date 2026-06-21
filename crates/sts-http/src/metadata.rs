use super::*;

#[path = "metadata/errors.rs"]
mod errors;
#[path = "metadata/forms.rs"]
mod forms;

pub use errors::HttpError;
pub(crate) use forms::{
    OnlineTokenForm, parse_online_token_form, parse_token_form, required_online_token,
};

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

/// Liveness: the process is running and the HTTP stack can answer. Cheap, local,
/// no dependency checks — k8s should restart only on a wedged process, not on a
/// transient dependency blip (#207). Always 200 when the event loop is alive.
pub(crate) async fn livez() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

/// Readiness: can this pod actually mint/serve tokens right now? Gates on the
/// signing key, trust material, and required replay/revocation backends. A pod
/// failing this is pulled from Service endpoints without being killed (#207/#276).
pub(crate) async fn readyz(State(state): State<HttpState>) -> impl IntoResponse {
    if state.is_ready().await {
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
