use super::*;

/// Build the Axum router for the public STS endpoints.
///
/// RFC 8414 metadata, RFC 8693 token exchange, and JWKS publication are exposed
/// here; the route handlers call lower crates for policy, verification, replay,
/// and signing instead of reimplementing those rules in transport.
pub fn router(state: HttpState) -> Router {
    let mut app = Router::new()
        .route("/token", post(token).fallback(token_method_not_allowed))
        .route("/introspect", post(introspect).get(method_not_allowed))
        .route("/revoke", post(revoke).get(method_not_allowed))
        // Health endpoints (#207): /livez = process is up; /readyz gates on real
        // readiness (signing key + JWKS loaded) so k8s only routes to a usable pod.
        .route("/livez", get(livez))
        .route("/readyz", get(readyz))
        .route("/jwks", get(jwks))
        .route("/openapi.json", get(openapi))
        .route("/.well-known/oauth-authorization-server", get(metadata));

    if state.config.enable_metrics {
        app = app.route("/metrics", get(metrics));
    }

    if let Some(path) = state.issuer_path() {
        app = app
            .route(&format!("{path}/token"), post(token).fallback(token_method_not_allowed))
            .route(&format!("{path}/introspect"), post(introspect).get(method_not_allowed))
            .route(&format!("{path}/revoke"), post(revoke).get(method_not_allowed))
            .route(&format!("{path}/jwks"), get(jwks))
            .route(&format!("/.well-known/oauth-authorization-server{path}"), get(metadata));
    }

    app.with_state(state)
}
