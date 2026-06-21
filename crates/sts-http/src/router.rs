use super::*;
use axum::extract::Request;
use axum::middleware::{self, Next};
use tower_http::trace::{DefaultOnResponse, TraceLayer};
use tracing::{Level, info_span};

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
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(|request: &http::Request<_>| {
                    let request_id = request
                        .headers()
                        .get(X_REQUEST_ID)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("<invalid>");
                    info_span!(
                        "request",
                        method = %request.method(),
                        path = %request.uri().path(),
                        version = ?request.version(),
                        request_id = %request_id
                    )
                })
                .on_response(DefaultOnResponse::new().level(Level::INFO)),
        )
        .layer(middleware::from_fn(request_id_middleware))
}

async fn request_id_middleware(mut request: Request, next: Next) -> Response {
    let request_id =
        request.headers().get(X_REQUEST_ID).cloned().unwrap_or_else(generated_request_id);
    request.headers_mut().insert(X_REQUEST_ID, request_id.clone());

    let mut response = next.run(request).await;
    response.headers_mut().insert(X_REQUEST_ID, request_id);
    response
}

fn generated_request_id() -> HeaderValue {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    HeaderValue::from_str(&encoded).unwrap_or_else(|_| HeaderValue::from_static("unavailable"))
}
