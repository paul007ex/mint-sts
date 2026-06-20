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
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route("/mcp", any(protected_resource_challenge))
        .route("/{resource}/mcp", any(protected_resource_challenge))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata).post(method_not_allowed),
        )
        .route(
            "/.well-known/oauth-protected-resource/{*resource}",
            get(protected_resource_metadata).post(method_not_allowed),
        );

    if state.config.enable_metrics {
        app = app.route("/metrics", get(metrics));
    }

    if let Some(path) = state.issuer_path() {
        app = app
            .route(&format!("{path}/token"), post(token).fallback(token_method_not_allowed))
            .route(&format!("{path}/introspect"), post(introspect).get(method_not_allowed))
            .route(&format!("{path}/revoke"), post(revoke).get(method_not_allowed))
            .route(&format!("{path}/jwks"), get(jwks))
            .route(&format!("/.well-known/oauth-authorization-server{path}"), get(metadata))
            .route(&format!("{path}/mcp"), any(protected_resource_challenge))
            .route(&format!("{path}/{{resource}}/mcp"), any(protected_resource_challenge))
            .route(
                &format!("/.well-known/oauth-protected-resource{path}"),
                get(protected_resource_metadata).post(method_not_allowed),
            );
    }

    app.with_state(state)
}
