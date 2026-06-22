use axum::body::Body;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::header::{ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, PRAGMA, WWW_AUTHENTICATE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePrivateKey;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use sts_config::{
    ConfigSource, ImpersonationPolicyEntry, ImpersonationSelector, RuntimeConfig,
    TargetPolicyEntry, TokenExchangeMode,
};
use sts_core::{ACCESS_TOKEN_TYPE, JWT_TOKEN_TYPE, MintedClaims, TOKEN_EXCHANGE_GRANT_TYPE};
use sts_http::{HttpState, router};
use sts_jose::{JoseError, JoseErrorKind, JoseSigner, JwksDocument, RsaJoseSigner};
use sts_replay::{FileReplayStore, ReplayPolicy};
use tower::ServiceExt;
use url::Url;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

trait TestValue<T> {
    fn into_test_result(self, label: &'static str) -> TestResult<T>;
}

impl<T, E: std::fmt::Display> TestValue<T> for Result<T, E> {
    fn into_test_result(self, label: &'static str) -> TestResult<T> {
        self.map_err(|err| format!("{label}: {err}").into())
    }
}

impl<T> TestValue<T> for Option<T> {
    fn into_test_result(self, label: &'static str) -> TestResult<T> {
        self.ok_or_else(|| format!("missing value: {label}").into())
    }
}

#[derive(Debug, Clone, Serialize)]
struct SubjectWireClaims {
    iss: String,
    sub: String,
    aud: String,
    scope: String,
    exp: i64,
    iat: i64,
}

#[derive(Debug, Clone, Serialize)]
struct SubjectAuthContextWireClaims {
    iss: String,
    sub: String,
    aud: String,
    scope: String,
    exp: i64,
    iat: i64,
    auth_time: i64,
    acr: String,
    amr: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct AssertionWireClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    jti: String,
}

#[derive(Debug, Clone, Serialize)]
struct DpopProofClaims {
    jti: String,
    htm: String,
    htu: String,
    iat: i64,
}

fn signer(_seed: u64, kid: &str) -> TestResult<RsaJoseSigner> {
    RsaJoseSigner::generate_for_tests(kid).into_test_result("signer")
}

struct FailingSigner {
    jwks: JwksDocument,
}

impl JoseSigner for FailingSigner {
    fn alg(&self) -> &'static str {
        "RS256"
    }

    fn sign_claims(&self, _claims: &MintedClaims) -> Result<String, JoseError> {
        Err(JoseError::new(JoseErrorKind::InvalidClaims, "internal detail that must NOT leak"))
    }

    fn public_jwks(&self) -> JwksDocument {
        self.jwks.clone()
    }

    fn verify_claims(&self, _token: &str) -> Result<MintedClaims, JoseError> {
        Err(JoseError::new(JoseErrorKind::VerificationFailed, "not used by HTTP tests"))
    }
}

fn test_state() -> TestResult<(HttpState, RsaJoseSigner, RsaJoseSigner, RsaJoseSigner)> {
    let (state, _, subject_signer, actor_signer, client_signer) = test_state_with_sts_signer()?;
    Ok((state, subject_signer, actor_signer, client_signer))
}

fn test_state_with_sts_signer()
-> TestResult<(HttpState, RsaJoseSigner, RsaJoseSigner, RsaJoseSigner, RsaJoseSigner)> {
    let sts_signer = signer(10, "sts-kid")?;
    let subject_signer = signer(11, "subject-kid")?;
    let actor_signer = signer(12, "chat-mcp-actor-key-1")?;
    let client_signer = signer(13, "chat-mcp-key-1")?;
    let mut config = RuntimeConfig::from_source(&ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        ("CLIENT_IDS", "chat-mcp"),
        ("OBO_STS_ISSUER", "https://sts.example"),
        ("STS_HTTP_ADDR", "127.0.0.1:8080"),
        ("GATEWAY_ACTOR_ID", "chat-mcp"),
        ("STS_TOKEN_EXCHANGE_MODE", "both"),
        ("CLIENT_AUTH_POLICY", "auto"),
        ("STS_REPLAY_BACKEND", "memory"),
        ("STS_REVOCATION_BACKEND", "memory"),
        ("LOG_LEVEL", "info"),
        ("STS_SECRETS_DIR", "/tmp/mint-sts-contract-secrets"),
        ("IDP_JWKS_FILE", "/tmp/mint-sts-contract-idp-jwks.json"),
        ("ACTOR_JWKS_FILE", "/tmp/mint-sts-contract-actor-jwks.json"),
        ("CLIENT_JWKS_FILE", "/tmp/mint-sts-contract-client-jwks.json"),
        ("OBO_STS_KEY_FILE", "/tmp/mint-sts-contract-signing-key.pem"),
        ("STS_SIGNING_PROVIDER", "file"),
        ("STS_SIGNING_KID", "sts-kid"),
        ("STS_SIGNING_ALG", "RS256"),
        ("STS_PQC_PREFERRED", "false"),
        ("STS_ALLOW_NON_PQC", "true"),
        ("STS_INBOUND_PQC_PREFERRED", "false"),
        ("STS_ALLOW_NON_PQC_INBOUND", "true"),
        ("STS_INBOUND_ASSERTION_ALGS", "RS256"),
            ("STS_SUBJECT_TOKEN_SIGNING_ALGS", "RS256"),
            (
                "TARGET_POLICY_JSON",
                r#"{"api://chat-mcp":{"allowed_scopes":["chat.read","chat.write"],"default_scopes":["chat.read"]}}"#,
            ),
    ]))
    .into_test_result("config")?;
    config.require_subject_binding = false;
    let state = HttpState::new(
        config,
        sts_signer.clone(),
        subject_signer.public_jwks(),
        actor_signer.public_jwks(),
        client_signer.public_jwks(),
        ReplayPolicy::in_memory(),
    );
    Ok((state, sts_signer, subject_signer, actor_signer, client_signer))
}

fn path_bearing_state() -> TestResult<HttpState> {
    let (mut state, _, _, _) = test_state()?;
    state.config.our_issuer = "https://sts.example/tenant1".to_string();
    Ok(state)
}

fn allow_impersonation_anywhere(state: &mut HttpState, client_id: &str) {
    state.config.impersonation_policy.clients.insert(
        client_id.to_string(),
        ImpersonationPolicyEntry {
            targets: ImpersonationSelector::Any,
            subjects: ImpersonationSelector::Any,
        },
    );
}

fn unix_now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

fn signed_subject_token(signer: &RsaJoseSigner, now: i64) -> TestResult<String> {
    signed_subject_token_with_exp_delta(signer, now, 600)
}

fn signed_subject_token_with_exp_delta(
    signer: &RsaJoseSigner,
    now: i64,
    exp_delta: i64,
) -> TestResult<String> {
    signer
        .sign_json_claims(&SubjectWireClaims {
            iss: "https://issuer.example/oauth2/default".to_string(),
            sub: "alice@example.com".to_string(),
            aud: "api://obo".to_string(),
            scope: "chat.read chat.write".to_string(),
            exp: now + exp_delta,
            iat: now,
        })
        .into_test_result("subject token")
}

fn signed_subject_token_with_auth_context(signer: &RsaJoseSigner, now: i64) -> TestResult<String> {
    signer
        .sign_json_claims(&SubjectAuthContextWireClaims {
            iss: "https://issuer.example/oauth2/default".to_string(),
            sub: "alice@example.com".to_string(),
            aud: "api://obo".to_string(),
            scope: "chat.read chat.write".to_string(),
            exp: now + 600,
            iat: now,
            auth_time: now - 120,
            acr: "urn:mace:incommon:iap:silver".to_string(),
            amr: vec!["mfa".to_string(), "otp".to_string()],
        })
        .into_test_result("subject token")
}

fn signed_subject_token_with_may_act(
    signer: &RsaJoseSigner,
    now: i64,
    may_act: Value,
) -> TestResult<String> {
    signer
        .sign_json_claims(&json!({
            "iss": "https://issuer.example/oauth2/default",
            "sub": "alice@example.com",
            "aud": "api://obo",
            "scope": "chat.read chat.write",
            "exp": now + 600,
            "iat": now,
            "may_act": may_act,
        }))
        .into_test_result("subject token")
}

fn signed_subject_token_with_act(
    signer: &RsaJoseSigner,
    now: i64,
    act: Value,
) -> TestResult<String> {
    signer
        .sign_json_claims(&json!({
            "iss": "https://issuer.example/oauth2/default",
            "sub": "alice@example.com",
            "aud": "api://obo",
            "scope": "chat.read chat.write",
            "exp": now + 600,
            "iat": now,
            "act": act,
        }))
        .into_test_result("subject token")
}

fn signed_assertion(signer: &RsaJoseSigner, now: i64, jti: &str) -> TestResult<String> {
    signed_assertion_for_audience(signer, now, jti, 300, "https://sts.example")
}

fn signed_assertion_with_exp_delta(
    signer: &RsaJoseSigner,
    now: i64,
    jti: &str,
    exp_delta: i64,
) -> TestResult<String> {
    signed_assertion_for_audience(signer, now, jti, exp_delta, "https://sts.example")
}

fn signed_assertion_for_audience(
    signer: &RsaJoseSigner,
    now: i64,
    jti: &str,
    exp_delta: i64,
    audience: &str,
) -> TestResult<String> {
    signed_assertion_for_identity(signer, now, jti, exp_delta, audience, "chat-mcp")
}

fn signed_assertion_for_identity(
    signer: &RsaJoseSigner,
    now: i64,
    jti: &str,
    exp_delta: i64,
    audience: &str,
    identity: &str,
) -> TestResult<String> {
    signer
        .sign_json_claims(&AssertionWireClaims {
            iss: identity.to_string(),
            sub: identity.to_string(),
            aud: audience.to_string(),
            exp: now + exp_delta,
            iat: now,
            jti: jti.to_string(),
        })
        .into_test_result("assertion")
}

async fn read_json(response: Response<Body>) -> TestResult<Value> {
    let bytes = response.into_body().collect().await.into_test_result("body")?.to_bytes();
    serde_json::from_slice(&bytes).into_test_result("json")
}

async fn post_token_form(state: HttpState, body: String) -> TestResult<Response<Body>> {
    post_token_form_with_dpop_values(state, body, &[]).await
}

async fn get_path(state: HttpState, uri: &str) -> TestResult<Response<Body>> {
    Ok(router(state)
        .oneshot(Request::builder().method(Method::GET).uri(uri).body(Body::empty())?)
        .await?)
}

async fn request_path(
    state: HttpState,
    method: Method,
    uri: &str,
    extra_headers: &[(&str, &str)],
) -> TestResult<Response<Body>> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }
    Ok(router(state).oneshot(builder.body(Body::empty())?).await?)
}

fn www_authenticate(response: &Response<Body>) -> Option<&str> {
    response.headers().get(WWW_AUTHENTICATE).and_then(|value| value.to_str().ok())
}

fn assert_no_resource_metadata_challenge(response: &Response<Body>) {
    assert!(
        !www_authenticate(response).unwrap_or("").contains("resource_metadata="),
        "STS/AS endpoint must not emit RFC 9728 protected-resource challenge"
    );
}

async fn post_form_to_uri(state: HttpState, uri: &str, body: String) -> TestResult<Response<Body>> {
    Ok(router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .into_test_result("request body")?,
        )
        .await?)
}

async fn post_token_raw(
    state: HttpState,
    body: impl Into<Body>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> TestResult<Response<Body>> {
    let mut builder = Request::builder().method(Method::POST).uri("/token");
    if let Some(content_type) = content_type {
        builder = builder.header(CONTENT_TYPE, content_type);
    }
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }
    Ok(router(state).oneshot(builder.body(body.into())?).await?)
}

async fn post_token_form_with_dpop_values(
    state: HttpState,
    body: String,
    dpop_values: &[&str],
) -> TestResult<Response<Body>> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/token")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    for value in dpop_values {
        builder = builder.header("DPoP", *value);
    }
    Ok(router(state)
        .oneshot(builder.body(Body::from(body)).into_test_result("request body")?)
        .await?)
}

fn delegation_form(subject_token: &str, actor_token: &str) -> TestResult<String> {
    serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .into_test_result("form")
}

fn impersonation_form(subject_token: &str, client_assertion: &str) -> TestResult<String> {
    serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion),
        ("client_id", "chat-mcp"),
    ])
    .into_test_result("form")
}

fn introspection_form(token: &str, client_assertion: &str) -> TestResult<String> {
    serde_urlencoded::to_string([
        ("token", token),
        ("token_type_hint", "access_token"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion),
        ("client_id", "chat-mcp"),
    ])
    .into_test_result("form")
}

fn revocation_form(token: &str, client_assertion: &str) -> TestResult<String> {
    revocation_form_for_client(token, client_assertion, "chat-mcp")
}

fn revocation_form_for_client(
    token: &str,
    client_assertion: &str,
    client_id: &str,
) -> TestResult<String> {
    serde_urlencoded::to_string([
        ("token", token),
        ("token_type_hint", "access_token"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion),
        ("client_id", client_id),
    ])
    .into_test_result("form")
}

async fn post_introspect_form(state: HttpState, body: String) -> TestResult<Response<Body>> {
    post_form_to_uri(state, "/introspect", body).await
}

async fn post_revoke_form(state: HttpState, body: String) -> TestResult<Response<Body>> {
    post_form_to_uri(state, "/revoke", body).await
}

async fn post_raw_to_uri(
    state: HttpState,
    uri: &str,
    body: impl Into<Body>,
    content_type: Option<&str>,
) -> TestResult<Response<Body>> {
    let mut builder = Request::builder().method(Method::POST).uri(uri);
    if let Some(content_type) = content_type {
        builder = builder.header(CONTENT_TYPE, content_type);
    }
    Ok(router(state).oneshot(builder.body(body.into())?).await?)
}

async fn minted_delegation_token(
    state: HttpState,
    subject_signer: &RsaJoseSigner,
    actor_signer: &RsaJoseSigner,
    actor_jti: &str,
) -> TestResult<String> {
    let now = unix_now();
    let subject_token = signed_subject_token(subject_signer, now)?;
    let actor_token = signed_assertion(actor_signer, now, actor_jti)?;
    let response = post_token_form(state, delegation_form(&subject_token, &actor_token)?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    Ok(body["access_token"].as_str().into_test_result("access token")?.to_string())
}

async fn minted_impersonation_token(
    state: HttpState,
    subject_signer: &RsaJoseSigner,
    client_signer: &RsaJoseSigner,
    client_jti: &str,
) -> TestResult<String> {
    let now = unix_now();
    let subject_token = signed_subject_token(subject_signer, now)?;
    let client_assertion = signed_assertion(client_signer, now, client_jti)?;
    let response =
        post_token_form(state, impersonation_form(&subject_token, &client_assertion)?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    Ok(body["access_token"].as_str().into_test_result("access token")?.to_string())
}

fn signed_sts_access_token(
    signer: &RsaJoseSigner,
    now: i64,
    issuer: &str,
    audience: &str,
    exp_delta: i64,
) -> TestResult<String> {
    signer
        .sign_claims(&MintedClaims::new(
            issuer,
            "alice@example.com",
            audience,
            "chat.read",
            now,
            now + exp_delta,
            format!("minted-test-jti-{now}-{audience}"),
            "chat-mcp",
        ))
        .into_test_result("minted token")
}

fn tamper_signature(token: &str) -> String {
    let mut parts = token.split('.').map(ToString::to_string).collect::<Vec<_>>();
    assert_eq!(parts.len(), 3);
    parts[2].push('A');
    parts.join(".")
}

async fn assert_inactive_only(response: Response<Body>) -> TestResult {
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    assert_eq!(body, json!({"active": false}));
    Ok(())
}

#[tokio::test]
async fn contract_openapi_json_is_curated_and_docs_are_absent_by_default() -> TestResult {
    let (state, _, _, _) = test_state()?;

    let response = get_path(state.clone(), "/openapi.json").await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(CONTENT_TYPE).and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    let body = read_json(response).await?;
    assert_eq!(body["openapi"], "3.1.0");
    assert_eq!(body["info"]["version"], env!("CARGO_PKG_VERSION"));
    let paths = body["paths"].as_object().into_test_result("paths")?;
    assert!(paths.contains_key("/token"));
    assert!(paths.contains_key("/introspect"));
    assert!(paths.contains_key("/revoke"));
    assert!(paths.contains_key("/jwks"));
    assert!(paths.contains_key("/.well-known/oauth-authorization-server"));
    assert!(!paths.contains_key("/.well-known/oauth-protected-resource"));
    assert!(!paths.contains_key("/mcp"));
    assert!(!paths.contains_key("/{resource}/mcp"));
    assert!(!paths.contains_key("/exchange"));
    assert!(!paths.contains_key("/gateway_exchange"));
    assert!(!paths.contains_key("/metrics"));

    assert_eq!(get_path(state.clone(), "/docs").await?.status(), StatusCode::NOT_FOUND);
    assert_eq!(get_path(state, "/redoc").await?.status(), StatusCode::NOT_FOUND);
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteClass {
    DocumentedProtocol,
    Operational,
    DynamicPathBearing,
}

#[derive(Debug)]
struct RouteSpec {
    path: String,
    spec: &'static str,
    class: RouteClass,
    documented_in_openapi: bool,
}

#[derive(Debug)]
struct RouteTemplate<'a> {
    path: &'a str,
    spec: &'static str,
    class: RouteClass,
    documented_in_openapi: bool,
}

fn route_traceability_matrix(include_metrics: bool, issuer_path: Option<&str>) -> Vec<RouteSpec> {
    const BASE_ROUTES: [RouteTemplate<'static>; 7] = [
        RouteTemplate {
            path: "/token",
            spec: "RFC 8693 (Token Exchange)",
            class: RouteClass::DocumentedProtocol,
            documented_in_openapi: true,
        },
        RouteTemplate {
            path: "/introspect",
            spec: "RFC 7662 (Token Introspection)",
            class: RouteClass::DocumentedProtocol,
            documented_in_openapi: true,
        },
        RouteTemplate {
            path: "/revoke",
            spec: "RFC 7009 (Token Revocation)",
            class: RouteClass::DocumentedProtocol,
            documented_in_openapi: true,
        },
        RouteTemplate {
            path: "/jwks",
            spec: "JOSE/JWK/JWKS",
            class: RouteClass::DocumentedProtocol,
            documented_in_openapi: true,
        },
        RouteTemplate {
            path: "/.well-known/oauth-authorization-server",
            spec: "RFC 8414 (OAuth 2.0 AS Metadata)",
            class: RouteClass::DocumentedProtocol,
            documented_in_openapi: true,
        },
        RouteTemplate {
            path: "/livez",
            spec: "Operational health check",
            class: RouteClass::Operational,
            documented_in_openapi: false,
        },
        RouteTemplate {
            path: "/readyz",
            spec: "Operational readiness check",
            class: RouteClass::Operational,
            documented_in_openapi: false,
        },
    ];

    const ISSUER_PREFIX_ROUTES: [RouteTemplate<'static>; 5] = [
        RouteTemplate {
            path: "{path}/token",
            spec: "RFC 8693 (Token Exchange)",
            class: RouteClass::DynamicPathBearing,
            documented_in_openapi: false,
        },
        RouteTemplate {
            path: "{path}/introspect",
            spec: "RFC 7662 (Token Introspection)",
            class: RouteClass::DynamicPathBearing,
            documented_in_openapi: false,
        },
        RouteTemplate {
            path: "{path}/revoke",
            spec: "RFC 7009 (Token Revocation)",
            class: RouteClass::DynamicPathBearing,
            documented_in_openapi: false,
        },
        RouteTemplate {
            path: "{path}/jwks",
            spec: "JOSE/JWK/JWKS",
            class: RouteClass::DynamicPathBearing,
            documented_in_openapi: false,
        },
        RouteTemplate {
            path: "/.well-known/oauth-authorization-server{path}",
            spec: "RFC 8414 (OAuth 2.0 AS Metadata)",
            class: RouteClass::DynamicPathBearing,
            documented_in_openapi: false,
        },
    ];

    let mut routes = Vec::new();
    for route in BASE_ROUTES {
        routes.push(RouteSpec {
            path: route.path.to_string(),
            spec: route.spec,
            class: route.class,
            documented_in_openapi: route.documented_in_openapi,
        });
    }
    if include_metrics {
        routes.push(RouteSpec {
            path: "/metrics".to_string(),
            spec: "Operational Prometheus surface",
            class: RouteClass::Operational,
            documented_in_openapi: false,
        });
    }

    if let Some(path) = issuer_path {
        for route in ISSUER_PREFIX_ROUTES {
            routes.push(RouteSpec {
                path: route.path.replace("{path}", path),
                spec: route.spec,
                class: route.class,
                documented_in_openapi: route.documented_in_openapi,
            });
        }
    }

    routes
}

fn route_with_path_from_issuer(issuer: &str) -> Option<String> {
    let parsed = Url::parse(issuer).ok()?;
    let path = parsed.path().trim_end_matches('/');
    if path.is_empty() { None } else { Some(path.to_string()) }
}

#[tokio::test]
async fn contract_openapi_router_classification_matrix() -> TestResult {
    let mut state = test_state_with_sts_signer()?.0;
    let openapi: serde_json::Value = serde_json::from_str(include_str!("../openapi.json"))
        .map_err(|err| format!("openapi.json parse failure: {err}"))?;
    let openapi_paths: BTreeSet<String> = openapi
        .get("paths")
        .and_then(|paths| paths.as_object())
        .ok_or("openapi.json missing paths object")?
        .keys()
        .map(|path| path.to_string())
        .collect();

    let mut route_matrix = route_traceability_matrix(false, None);
    route_matrix.extend(route_traceability_matrix(false, Some("/tenant1")));
    let route_paths: BTreeSet<String> =
        route_matrix.iter().map(|entry| entry.path.clone()).collect();
    assert!(!route_paths.is_empty());

    for path in openapi_paths.iter() {
        assert!(
            route_paths.contains(path),
            "openapi route '{path}' is not represented in router surface expectations",
        );
    }

    let documented_routes_by_spec: BTreeMap<&str, usize> = route_matrix
        .iter()
        .filter(|entry| entry.documented_in_openapi)
        .fold(BTreeMap::new(), |mut acc, entry| {
            *acc.entry(entry.spec).or_insert(0) += 1;
            acc
        });
    assert!(!documented_routes_by_spec.is_empty());

    for route in route_matrix {
        let in_openapi = openapi_paths.contains(&route.path);
        if route.documented_in_openapi {
            assert!(
                in_openapi,
                "route '{}' ({}) is marked documented but absent from openapi.json",
                route.path, route.spec
            );
        } else {
            match route.class {
                RouteClass::Operational | RouteClass::DynamicPathBearing => {
                    assert!(
                        !in_openapi,
                        "route '{}' ({}) appears in openapi.json but is intentionally classified {}",
                        route.path,
                        route.spec,
                        route.class.as_str()
                    );
                }
                RouteClass::DocumentedProtocol => {
                    assert!(
                        in_openapi,
                        "route '{}' ({}) is treated as documented protocol but is missing from openapi.json",
                        route.path, route.spec
                    );
                }
            }
        }
    }

    state.config.enable_metrics = true;
    let metric_routes = route_traceability_matrix(
        true,
        route_with_path_from_issuer("https://sts.example/tenant1").as_deref(),
    );
    assert!(
        metric_routes
            .iter()
            .any(|entry| entry.path == "/metrics" && entry.class == RouteClass::Operational),
        "metrics route should be operational when enabled"
    );

    Ok(())
}

impl RouteClass {
    fn as_str(self) -> &'static str {
        match self {
            RouteClass::DocumentedProtocol => "documented_protocol",
            RouteClass::Operational => "operational",
            RouteClass::DynamicPathBearing => "dynamic_path_bearing",
        }
    }
}

#[tokio::test]
async fn contract_metrics_are_opt_in_and_expose_expected_names() -> TestResult {
    let (mut state, _, _, _) = test_state()?;

    assert_eq!(get_path(state.clone(), "/metrics").await?.status(), StatusCode::NOT_FOUND);

    state.config.enable_metrics = true;
    let response = get_path(state, "/metrics").await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .starts_with("text/plain")
    );
    let body = response.into_body().collect().await.into_test_result("body")?.to_bytes();
    let body = std::str::from_utf8(&body).into_test_result("utf8 metrics")?;
    assert!(body.contains("sts_exchanges_total"));
    assert!(body.contains("sts_denials_total"));
    assert!(body.contains("sts_replay_cache_size"));
    Ok(())
}

#[tokio::test]
async fn contract_request_id_is_generated_and_propagated() -> TestResult {
    let (state, _, _, _) = test_state()?;

    let generated = get_path(state.clone(), "/livez").await?;
    let generated_id = generated
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .into_test_result("generated x-request-id")?;
    assert!(!generated_id.trim().is_empty());

    let supplied_id = "external-correlation-123";
    let propagated =
        request_path(state, Method::GET, "/livez", &[("x-request-id", supplied_id)]).await?;
    assert_eq!(
        propagated.headers().get("x-request-id").and_then(|value| value.to_str().ok()),
        Some(supplied_id)
    );

    Ok(())
}

#[tokio::test]
async fn contract_metrics_record_token_success_and_denial_without_changing_errors() -> TestResult {
    let (mut state, subject_signer, actor_signer, _) = test_state()?;
    state.config.enable_metrics = true;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "metrics-actor-jti")?;

    let response =
        post_token_form(state.clone(), delegation_form(&subject_token, &actor_token)?).await?;
    assert_eq!(response.status(), StatusCode::OK);

    let response = post_token_raw(state.clone(), "{}", Some("application/json"), &[]).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");

    let response = get_path(state, "/metrics").await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.into_test_result("body")?.to_bytes();
    let body = std::str::from_utf8(&body).into_test_result("utf8 metrics")?;
    assert!(body.contains("sts_exchanges_total{result=\"minted\"} 1"));
    assert!(body.contains("sts_exchanges_total{result=\"denied\"} 1"));
    assert!(body.contains("sts_denials_total{error=\"invalid_request\"} 1"));
    Ok(())
}

fn set_chat_target_signing_policy(
    state: &mut HttpState,
    accepted_token_signing_algs: &[&str],
    pqc_required: bool,
) -> TestResult<()> {
    let entry = state
        .config
        .target_policy
        .targets
        .get_mut("api://chat-mcp")
        .into_test_result("chat target policy")?;
    entry.accepted_token_signing_algs =
        BTreeSet::from_iter(accepted_token_signing_algs.iter().map(|alg| (*alg).to_string()));
    entry.pqc_required = pqc_required;
    Ok(())
}

fn set_chat_target_require_dpop(state: &mut HttpState, require_dpop: bool) -> TestResult<()> {
    let entry = state
        .config
        .target_policy
        .targets
        .get_mut("api://chat-mcp")
        .into_test_result("chat target policy")?;
    entry.require_dpop = require_dpop;
    Ok(())
}

#[tokio::test]
async fn contract_pqc_preferred_without_fallback_rejects_rs256_without_consuming_replay()
-> TestResult {
    let (mut state, subject_signer, actor_signer, _) = test_state()?;
    state.config.pqc_preferred = true;
    state.config.allow_non_pqc = false;
    set_chat_target_signing_policy(&mut state, &["ML-DSA-65", "RS256"], false)?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-pqc-fail-closed")?;
    let body = delegation_form(&subject_token, &actor_token)?;

    let rejected = post_token_form(state.clone(), body.clone()).await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let rejected_body = read_json(rejected).await?;
    assert_eq!(rejected_body["error"], "invalid_target");
    assert!(
        rejected_body["error_description"].as_str().unwrap_or("").contains("fallback is disabled")
    );

    let mut fallback_state = state;
    fallback_state.config.allow_non_pqc = true;
    let accepted = post_token_form(fallback_state, body).await?;
    assert_eq!(accepted.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn contract_pqc_preferred_explicit_fallback_mints_rs256_with_safe_evidence() -> TestResult {
    let (mut state, subject_signer, actor_signer, _) = test_state()?;
    state.config.enable_metrics = true;
    state.config.pqc_preferred = true;
    state.config.allow_non_pqc = true;
    set_chat_target_signing_policy(&mut state, &["ML-DSA-65", "RS256"], false)?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-pqc-explicit-fallback")?;

    let response =
        post_token_form(state.clone(), delegation_form(&subject_token, &actor_token)?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    assert_eq!(body["signing_alg_selected"], "RS256");
    assert_eq!(body["pqc_fallback"], true);
    assert_eq!(body["pqc_fallback_reason"], "pqc_signer_not_selected");
    let token = body["access_token"].as_str().into_test_result("access token")?;
    assert_eq!(jwt_segment(token, 0)?["alg"], "RS256");

    let metrics = get_path(state, "/metrics").await?;
    assert_eq!(metrics.status(), StatusCode::OK);
    let metrics_body = metrics.into_body().collect().await.into_test_result("body")?.to_bytes();
    let metrics_body = std::str::from_utf8(&metrics_body).into_test_result("utf8 metrics")?;
    assert!(
        metrics_body.contains("sts_token_signing_alg_total{alg=\"RS256\",pqc_fallback=\"true\"} 1")
    );
    Ok(())
}

#[tokio::test]
async fn contract_target_pqc_required_rejects_rs256_even_when_fallback_is_allowed() -> TestResult {
    let (mut state, subject_signer, actor_signer, _) = test_state()?;
    state.config.pqc_preferred = true;
    state.config.allow_non_pqc = true;
    set_chat_target_signing_policy(&mut state, &["ML-DSA-65", "RS256"], true)?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-pqc-required")?;

    let response = post_token_form(state, delegation_form(&subject_token, &actor_token)?).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_target");
    assert!(body["error_description"].as_str().unwrap_or("").contains("requires PQC"));
    Ok(())
}

#[tokio::test]
async fn contract_target_policy_rejects_actor_bound_to_wrong_backend_profile() -> TestResult {
    let (mut state, subject_signer, _actor_signer, _) = test_state()?;
    let databricks_signer = signer(90, "databricks-mcp-key-1")?;
    let servicenow_signer = signer(91, "servicenow-mcp-key-1")?;
    state.config.actor_ids.insert("databricks-mcp".to_string());
    state.config.actor_ids.insert("servicenow-mcp".to_string());
    state.actor_jwks.keys.extend(databricks_signer.public_jwks().keys);
    state.actor_jwks.keys.extend(servicenow_signer.public_jwks().keys);
    state.config.target_policy.targets.insert(
        "api://servicenow-mcp".to_string(),
        TargetPolicyEntry {
            allowed_scopes: BTreeSet::from(["servicenow.read".to_string()]),
            default_scopes: BTreeSet::from(["servicenow.read".to_string()]),
            allowed_actors: BTreeSet::from(["servicenow-mcp".to_string()]),
            allowed_clients: BTreeSet::new(),
            accepted_token_signing_algs: BTreeSet::new(),
            pqc_required: false,
            require_dpop: false,
        },
    );
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let databricks_actor = signed_assertion_for_identity(
        &databricks_signer,
        now,
        "databricks-cross-profile",
        300,
        "https://sts.example",
        "databricks-mcp",
    )?;
    let bad_form = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", databricks_actor.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://servicenow-mcp"),
        ("scope", "servicenow.read"),
    ])?;

    let rejected = post_token_form(state.clone(), bad_form).await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let body = read_json(rejected).await?;
    assert_eq!(body["error"], "invalid_target");
    assert!(body["error_description"].as_str().unwrap_or("").contains("not authorized"));

    let servicenow_actor = signed_assertion_for_identity(
        &servicenow_signer,
        now,
        "servicenow-profile-ok",
        300,
        "https://sts.example",
        "servicenow-mcp",
    )?;
    let good_form = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", servicenow_actor.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://servicenow-mcp"),
        ("scope", "servicenow.read"),
    ])?;
    let accepted = post_token_form(state, good_form).await?;
    assert_eq!(accepted.status(), StatusCode::OK);
    let body = read_json(accepted).await?;
    let token = body["access_token"].as_str().into_test_result("access token")?;
    let claims = jwt_segment(token, 1)?;
    assert_eq!(claims["aud"], "api://servicenow-mcp");
    assert_eq!(claims["act"]["sub"], "servicenow-mcp");
    Ok(())
}

#[tokio::test]
async fn contract_token_rejects_wrong_content_type_and_duplicate_form_params() -> TestResult {
    let (state, _, _, _) = test_state()?;

    let response = post_token_raw(state.clone(), "{}", Some("application/json"), &[]).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert!(body["error_description"].as_str().unwrap_or("").contains("Content-Type"));

    let duplicate_grant = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
    ])?;
    let response = post_token_form(state.clone(), duplicate_grant).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert!(body["error_description"].as_str().unwrap_or("").contains("grant_type"));

    let duplicate_audience = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", "bad-subject"),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://one"),
        ("audience", "api://two"),
    ])?;
    let response = post_token_form(state, duplicate_audience).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_target");
    assert!(body["error_description"].as_str().unwrap_or("").contains("multiple audience"));
    Ok(())
}

#[tokio::test]
async fn contract_actor_assertion_audience_uses_issuer_not_local_endpoint() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let local_endpoint = "http://127.0.0.1:8898";

    let local_audience_actor = signed_assertion_for_audience(
        &actor_signer,
        now,
        "actor-local-endpoint-aud",
        300,
        local_endpoint,
    )?;
    let rejected =
        post_token_form(state.clone(), delegation_form(&subject_token, &local_audience_actor)?)
            .await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let rejected_body = read_json(rejected).await?;
    assert_eq!(rejected_body["error"], "invalid_request");
    assert_eq!(
        rejected_body["error_description"].as_str().unwrap_or(""),
        "actor_token is malformed or invalid"
    );

    let issuer_audience_actor = signed_assertion_for_audience(
        &actor_signer,
        now,
        "actor-public-issuer-aud",
        300,
        "https://sts.example",
    )?;
    let accepted =
        post_token_form(state, delegation_form(&subject_token, &issuer_audience_actor)?).await?;
    assert_eq!(accepted.status(), StatusCode::OK);
    let accepted_body = read_json(accepted).await?;
    let token = accepted_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert_eq!(payload["iss"], "https://sts.example");
    assert_eq!(payload["aud"], "api://chat-mcp");
    assert_eq!(payload["act"]["sub"], "chat-mcp");
    Ok(())
}

#[tokio::test]
async fn token_method_not_allowed_is_hardened() -> TestResult {
    let (state, _, _, _) = test_state()?;

    for method in [Method::GET, Method::PUT] {
        let response = router(state.clone())
            .oneshot(Request::builder().method(method).uri("/token").body(Body::empty())?)
            .await?;

        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            response.headers().get(ALLOW).and_then(|value| value.to_str().ok()),
            Some("POST")
        );
        assert_eq!(
            response.headers().get(CACHE_CONTROL).and_then(|value| value.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            response.headers().get(PRAGMA).and_then(|value| value.to_str().ok()),
            Some("no-cache")
        );
        assert_eq!(
            response.headers().get("x-content-type-options").and_then(|value| value.to_str().ok()),
            Some("nosniff")
        );
    }
    Ok(())
}

#[tokio::test]
async fn rfc_oauth21_empty_grant_type_is_missing_not_unsupported() -> TestResult {
    let (state, _, _, _) = test_state()?;
    let body = serde_urlencoded::to_string([("grant_type", "")])?;
    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    Ok(())
}

#[tokio::test]
async fn rfc_oauth21_empty_requested_token_type_defaults_to_access_token() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-empty-requested-token-type")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("requested_token_type", ""),
    ])?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    assert_eq!(body["issued_token_type"], ACCESS_TOKEN_TYPE);
    Ok(())
}

#[tokio::test]
async fn rfc_oauth21_empty_audience_is_omitted_when_resource_is_present() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-empty-audience")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", ""),
        ("resource", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    assert_eq!(body["scope"], "chat.read");
    Ok(())
}

#[tokio::test]
async fn rfc_oauth21_empty_resource_is_omitted_when_audience_is_present() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-empty-resource")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("resource", ""),
        ("scope", "chat.read"),
    ])?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    assert_eq!(body["scope"], "chat.read");
    Ok(())
}

#[tokio::test]
async fn rfc_oauth21_empty_client_auth_fields_are_omitted_for_actor_delegation() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();

    for field in ["client_id", "client_assertion", "client_assertion_type"] {
        let subject_token = signed_subject_token(&subject_signer, now)?;
        let actor_token = signed_assertion(&actor_signer, now, &format!("actor-empty-{field}"))?;
        let body = serde_urlencoded::to_string([
            ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("actor_token", actor_token.as_str()),
            ("actor_token_type", JWT_TOKEN_TYPE),
            ("audience", "api://chat-mcp"),
            ("scope", "chat.read"),
            (field, ""),
        ])?;

        let response = post_token_form(state.clone(), body).await?;
        assert_eq!(response.status(), StatusCode::OK, "empty {field} should be omitted");
        let body = read_json(response).await?;
        assert_eq!(body["token_type"], "Bearer", "{field}");
    }
    Ok(())
}

#[tokio::test]
async fn rfc_oauth21_empty_actor_token_fields_keep_both_mode_fail_closed() -> TestResult {
    let (mut state, subject_signer, actor_signer, client_signer) = test_state()?;
    state.config.token_exchange_mode = TokenExchangeMode::Both;
    allow_impersonation_anywhere(&mut state, "chat-mcp");
    let now = unix_now();

    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-empty-actor-token-type")?;
    let empty_actor_type = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", ""),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])?;
    let response = post_token_form(state.clone(), empty_actor_type).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(body["error_description"], "actor_token_type required when actor_token is present");
    assert!(body.get("access_token").is_none());

    let subject_token = signed_subject_token(&subject_signer, now)?;
    let empty_actor_only = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", ""),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])?;
    let response = post_token_form(state.clone(), empty_actor_only).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_client");
    assert!(body.get("access_token").is_none());

    let subject_token = signed_subject_token(&subject_signer, now)?;
    let client_assertion = signed_assertion(&client_signer, now, "client-empty-actor-token")?;
    let empty_actor_with_client = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
        ("actor_token", ""),
    ])?;
    let response = post_token_form(state.clone(), empty_actor_with_client).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(body["error_description"], "actor_token required for delegation");
    assert!(body.get("access_token").is_none());

    let subject_token = signed_subject_token(&subject_signer, now)?;
    let client_assertion = signed_assertion(&client_signer, now, "client-empty-target")?;
    let missing_target = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])?;
    let response = post_token_form(state.clone(), missing_target).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_target");
    assert_eq!(body["error_description"], "no target audience supplied");
    assert!(body.get("access_token").is_none());

    let subject_token = signed_subject_token(&subject_signer, now)?;
    let malformed_actor = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", "not-a-jwt"),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])?;
    let response = post_token_form(state, malformed_actor).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert!(body.get("access_token").is_none());
    Ok(())
}

#[tokio::test]
async fn contract_authorization_header_client_auth_is_rejected() -> TestResult {
    let (state, _, _, _) = test_state()?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", "bad-subject"),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
    ])?;
    let response = post_token_raw(
        state.clone(),
        body,
        Some("application/x-www-form-urlencoded"),
        &[(AUTHORIZATION.as_str(), "Basic abc123")],
    )
    .await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers().get(WWW_AUTHENTICATE).and_then(|value| value.to_str().ok()),
        Some("Basic")
    );
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_client");
    assert_eq!(body["error_description"].as_str().unwrap_or(""), "client authentication failed");

    let mixed = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", "bad-subject"),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", "bad-assertion"),
        ("client_id", "chat-mcp"),
    ])?;
    let response = post_token_raw(
        state,
        mixed,
        Some("application/x-www-form-urlencoded"),
        &[(AUTHORIZATION.as_str(), "Bearer abc123")],
    )
    .await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers().get(WWW_AUTHENTICATE).and_then(|value| value.to_str().ok()),
        Some("Bearer")
    );
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_client");
    Ok(())
}

#[tokio::test]
async fn contract_unknown_extension_params_are_ignored() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-unknown-extension")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("unknown_extension", "ignored"),
    ])?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    assert_eq!(body["issued_token_type"], ACCESS_TOKEN_TYPE);
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["scope"], "chat.read");
    Ok(())
}

#[tokio::test]
async fn rfc_oauth21_duplicate_unknown_parameters_are_ignored() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-duplicate-unknown-extension")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("unknown_extension", "ignored"),
        ("unknown_extension", "still-ignored"),
    ])?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    assert_eq!(body["issued_token_type"], ACCESS_TOKEN_TYPE);
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["scope"], "chat.read");
    Ok(())
}

#[tokio::test]
async fn contract_actor_token_type_without_actor_token_is_rejected() -> TestResult {
    let (state, _, _, _) = test_state()?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", "bad-subject"),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
    ])?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(body["error_description"], "actor_token_type present without actor_token");
    Ok(())
}

#[tokio::test]
async fn contract_exchange_route_remains_absent() -> TestResult {
    let (state, _, _, _) = test_state()?;
    let response = router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/exchange")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("grant_type=x"))?,
        )
        .await?;

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    Ok(())
}

fn jwt_segment(token: &str, index: usize) -> TestResult<Value> {
    let segment = token.split('.').nth(index).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "missing JWT segment")
    })?;
    let bytes = URL_SAFE_NO_PAD.decode(segment.as_bytes())?;
    Ok(serde_json::from_slice(&bytes)?)
}

fn assert_expires_in_matches_payload_lifetime(
    response_body: &Value,
    payload: &Value,
) -> TestResult {
    let exp = payload["exp"]
        .as_i64()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "missing exp"))?;
    let iat = payload["iat"]
        .as_i64()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "missing iat"))?;
    let expires_in = response_body["expires_in"].as_i64().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "missing expires_in")
    })?;
    assert!(exp > iat, "successful exchanges must not mint an already-expired token");
    assert!(expires_in > 0, "successful exchanges must return a usable lifetime");
    assert_eq!(expires_in, exp - iat, "expires_in must match the minted token lifetime");
    Ok(())
}

fn dpop_proof(now: i64, jti: &str, htm: &str, htu: &str) -> TestResult<String> {
    let signing_key = SigningKey::from_slice(&[7_u8; 32])?;
    let verifying_key = signing_key.verifying_key();
    let point = verifying_key.to_encoded_point(false);
    let jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(point.x().ok_or("x coordinate")?),
        "y": URL_SAFE_NO_PAD.encode(point.y().ok_or("y coordinate")?),
        "alg": "ES256",
    });
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some("dpop+jwt".to_string());
    header.jwk = Some(serde_json::from_value(jwk)?);
    let der = signing_key.to_pkcs8_der()?;
    Ok(encode(
        &header,
        &DpopProofClaims {
            jti: jti.to_string(),
            htm: htm.to_string(),
            htu: htu.to_string(),
            iat: now,
        },
        &EncodingKey::from_ec_der(der.as_bytes()),
    )?)
}

#[tokio::test]
async fn contract_discovery_and_jwks_match_rust_contract_shape() -> TestResult {
    let (state, _, _, _) = test_state()?;
    let metadata_response = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(metadata_response.status(), StatusCode::OK);
    assert_eq!(
        metadata_response.headers().get(CACHE_CONTROL).and_then(|value| value.to_str().ok()),
        Some("public, max-age=300")
    );
    let metadata = read_json(metadata_response).await?;
    assert_eq!(metadata["issuer"], "https://sts.example");
    assert_eq!(metadata["token_endpoint"], "https://sts.example/token");
    assert_eq!(metadata["jwks_uri"], "https://sts.example/jwks");
    assert_eq!(metadata["introspection_endpoint"], "https://sts.example/introspect");
    assert_eq!(metadata["revocation_endpoint"], "https://sts.example/revoke");
    assert!(metadata.get("response_types_supported").is_none());
    assert_eq!(metadata["grant_types_supported"], json!([TOKEN_EXCHANGE_GRANT_TYPE]));
    assert_eq!(metadata["token_endpoint_auth_methods_supported"], json!(["private_key_jwt"]));
    assert_eq!(metadata["token_endpoint_auth_signing_alg_values_supported"], json!(["RS256"]));
    assert_eq!(metadata["subject_token_signing_alg_values_supported"], json!(["RS256"]));
    assert_eq!(
        metadata["introspection_endpoint_auth_methods_supported"],
        json!(["private_key_jwt"])
    );
    assert_eq!(
        metadata["introspection_endpoint_auth_signing_alg_values_supported"],
        json!(["RS256"])
    );
    assert_eq!(metadata["revocation_endpoint_auth_methods_supported"], json!(["private_key_jwt"]));
    assert_eq!(metadata["revocation_endpoint_auth_signing_alg_values_supported"], json!(["RS256"]));
    assert!(metadata.get("protected_resources").is_none());
    let dpop_algs = metadata["dpop_signing_alg_values_supported"]
        .as_array()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "missing DPoP algs"))?;
    assert!(dpop_algs.contains(&json!("ES256")));
    assert!(!dpop_algs.contains(&json!("HS256")));

    let jwks_response = router(state)
        .oneshot(Request::builder().method(Method::GET).uri("/jwks").body(Body::empty())?)
        .await?;
    assert_eq!(jwks_response.status(), StatusCode::OK);
    let jwks = read_json(jwks_response).await?;
    let key = &jwks["keys"][0];
    assert_eq!(key["kty"], "RSA");
    assert_eq!(key["kid"], "sts-kid");
    assert_eq!(key["use"], "sig");
    assert_eq!(key["alg"], "RS256");
    for private_member in ["d", "p", "q", "dp", "dq", "qi"] {
        assert!(key.get(private_member).is_none(), "JWKS leaked {private_member}");
    }
    Ok(())
}

#[tokio::test]
async fn rfc8414_omits_zero_element_metadata_arrays() -> TestResult {
    let (state, _, _, _) = test_state()?;
    let response = router(state)
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let metadata = read_json(response).await?;
    assert!(
        metadata.get("response_types_supported").is_none(),
        "zero-element metadata arrays must be omitted, got {metadata:?}"
    );
    Ok(())
}

#[tokio::test]
async fn gateway_resource_routes_are_absent_from_thin_sts_http() -> TestResult {
    let (state, _, _, _) = test_state()?;
    let cases = [
        (Method::GET, "/.well-known/oauth-protected-resource"),
        (Method::POST, "/.well-known/oauth-protected-resource"),
        (Method::GET, "/.well-known/oauth-protected-resource/databricks/mcp"),
        (Method::POST, "/gateway_exchange"),
        (Method::GET, "/mcp"),
        (Method::POST, "/mcp"),
        (Method::GET, "/databricks/mcp"),
        (Method::POST, "/databricks/mcp"),
    ];

    for (method, path) in cases {
        let response = request_path(
            state.clone(),
            method,
            path,
            &[(AUTHORIZATION.as_str(), "Bearer invalid-resource-token")],
        )
        .await?;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path} must not be an STS route");
        assert_no_resource_metadata_challenge(&response);
    }
    Ok(())
}

#[tokio::test]
async fn rfc9728_resource_challenge_is_not_added_to_sts_as_endpoints() -> TestResult {
    let (state, _, _, _) = test_state()?;

    let token_response =
        post_form_to_uri(state.clone(), "/token", "grant_type=x".to_string()).await?;
    assert_no_resource_metadata_challenge(&token_response);

    let introspect_response =
        post_form_to_uri(state.clone(), "/introspect", "token=x".to_string()).await?;
    assert_no_resource_metadata_challenge(&introspect_response);

    let revoke_response = post_form_to_uri(state.clone(), "/revoke", "token=x".to_string()).await?;
    assert_no_resource_metadata_challenge(&revoke_response);

    let jwks_response = get_path(state.clone(), "/jwks").await?;
    assert_no_resource_metadata_challenge(&jwks_response);

    let metadata_response = get_path(state, "/.well-known/oauth-authorization-server").await?;
    assert_no_resource_metadata_challenge(&metadata_response);
    Ok(())
}

#[tokio::test]
async fn rfc7662_introspection_active_delegation_token_returns_safe_claims() -> TestResult {
    let (state, subject_signer, actor_signer, client_signer) = test_state()?;
    let token = minted_delegation_token(
        state.clone(),
        &subject_signer,
        &actor_signer,
        "actor-introspect-1",
    )
    .await?;
    let now = unix_now();
    let client_assertion = signed_assertion(&client_signer, now, "client-introspect-active-1")?;

    let response =
        post_introspect_form(state, introspection_form(&token, &client_assertion)?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(CACHE_CONTROL).and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let body = read_json(response).await?;
    assert_eq!(body["active"], true);
    assert_eq!(body["iss"], "https://sts.example");
    assert_eq!(body["sub"], "alice@example.com");
    assert_eq!(body["aud"], "api://chat-mcp");
    assert_eq!(body["scope"], "chat.read");
    assert_eq!(body["client_id"], "chat-mcp");
    assert_eq!(body["act"]["sub"], "chat-mcp");
    assert!(body.get("jti").is_none(), "introspection must not leak raw jti");
    assert!(body.get("token").is_none(), "introspection must not echo raw token");
    Ok(())
}

#[tokio::test]
async fn rfc7662_introspection_active_impersonation_token_omits_act() -> TestResult {
    let (mut state, subject_signer, _, client_signer) = test_state()?;
    state.config.token_exchange_mode = TokenExchangeMode::Impersonation;
    allow_impersonation_anywhere(&mut state, "chat-mcp");
    let token = minted_impersonation_token(
        state.clone(),
        &subject_signer,
        &client_signer,
        "client-introspect-impersonation-mint",
    )
    .await?;
    let now = unix_now();
    let client_assertion =
        signed_assertion(&client_signer, now, "client-introspect-impersonation")?;

    let response =
        post_introspect_form(state, introspection_form(&token, &client_assertion)?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    assert_eq!(body["active"], true);
    assert_eq!(body["sub"], "alice@example.com");
    assert_eq!(body["aud"], "api://chat-mcp");
    assert!(body.get("act").is_none(), "impersonation token must not grow act in introspection");
    Ok(())
}

#[tokio::test]
async fn rfc7662_introspection_rejects_missing_or_bad_client_auth() -> TestResult {
    let (state, _, _, client_signer) = test_state()?;
    let no_auth = post_introspect_form(state.clone(), "token=opaque".to_string()).await?;
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
    let no_auth_body = read_json(no_auth).await?;
    assert_eq!(no_auth_body["error"], "invalid_client");

    let bad_auth = post_introspect_form(
        state.clone(),
        serde_urlencoded::to_string([
            ("token", "opaque"),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", "not-a-jwt"),
            ("client_id", "chat-mcp"),
        ])?,
    )
    .await?;
    assert_eq!(bad_auth.status(), StatusCode::UNAUTHORIZED);
    let bad_auth_body = read_json(bad_auth).await?;
    assert_eq!(bad_auth_body["error"], "invalid_client");

    let now = unix_now();
    let client_assertion =
        signed_assertion(&client_signer, now, "client-introspect-missing-token")?;
    let missing_token = post_introspect_form(
        state,
        serde_urlencoded::to_string([
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", client_assertion.as_str()),
            ("client_id", "chat-mcp"),
        ])?,
    )
    .await?;
    assert_eq!(missing_token.status(), StatusCode::BAD_REQUEST);
    let missing_token_body = read_json(missing_token).await?;
    assert_eq!(missing_token_body["error"], "invalid_request");
    Ok(())
}

#[tokio::test]
async fn rfc7662_introspection_inactive_cases_are_minimal() -> TestResult {
    let (state, sts_signer, _, _, client_signer) = test_state_with_sts_signer()?;
    let wrong_kid_signer = signer(91, "unknown-sts-kid")?;
    let now = unix_now();
    let valid =
        signed_sts_access_token(&sts_signer, now, "https://sts.example", "api://chat-mcp", 300)?;
    let cases = [
        ("malformed", "not-a-jwt".to_string()),
        (
            "expired",
            signed_sts_access_token(
                &sts_signer,
                now - 600,
                "https://sts.example",
                "api://chat-mcp",
                -1,
            )?,
        ),
        (
            "wrong-issuer",
            signed_sts_access_token(
                &sts_signer,
                now,
                "https://other-sts.example",
                "api://chat-mcp",
                300,
            )?,
        ),
        (
            "wrong-audience",
            signed_sts_access_token(&sts_signer, now, "https://sts.example", "api://other", 300)?,
        ),
        (
            "unknown-kid",
            signed_sts_access_token(
                &wrong_kid_signer,
                now,
                "https://sts.example",
                "api://chat-mcp",
                300,
            )?,
        ),
        ("bad-signature", tamper_signature(&valid)),
    ];

    for (name, token) in cases {
        let client_assertion =
            signed_assertion(&client_signer, now, &format!("client-introspect-inactive-{name}"))?;
        let response =
            post_introspect_form(state.clone(), introspection_form(&token, &client_assertion)?)
                .await?;
        assert_inactive_only(response).await?;
    }
    Ok(())
}

#[tokio::test]
async fn rfc7662_introspection_ignores_hint_and_unknown_params_safely() -> TestResult {
    let (state, subject_signer, actor_signer, client_signer) = test_state()?;
    let token = minted_delegation_token(
        state.clone(),
        &subject_signer,
        &actor_signer,
        "actor-introspect-2",
    )
    .await?;
    let now = unix_now();
    let client_assertion = signed_assertion(&client_signer, now, "client-introspect-hints-1")?;
    let body = serde_urlencoded::to_string([
        ("token", token.as_str()),
        ("token_type_hint", "unsupported-token-type"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
        ("unknown_parameter", "ignored"),
    ])?;

    let response = post_introspect_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    assert_eq!(body["active"], true);
    Ok(())
}

#[tokio::test]
async fn rfc7662_introspection_rejects_wrong_content_type() -> TestResult {
    let (state, _, _, _) = test_state()?;
    let response =
        post_raw_to_uri(state, "/introspect", "token=opaque", Some("application/json")).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    Ok(())
}

#[tokio::test]
async fn rfc7009_revocation_makes_introspection_inactive() -> TestResult {
    let (state, subject_signer, actor_signer, client_signer) = test_state()?;
    let token =
        minted_delegation_token(state.clone(), &subject_signer, &actor_signer, "actor-revoke-1")
            .await?;
    let now = unix_now();

    let active_assertion =
        signed_assertion(&client_signer, now, "client-revoke-introspect-before")?;
    let active_response =
        post_introspect_form(state.clone(), introspection_form(&token, &active_assertion)?).await?;
    let active = read_json(active_response).await?;
    assert_eq!(active["active"], true);

    let revoke_assertion = signed_assertion(&client_signer, now, "client-revoke-valid-1")?;
    let revoke_response =
        post_revoke_form(state.clone(), revocation_form(&token, &revoke_assertion)?).await?;
    assert_eq!(revoke_response.status(), StatusCode::OK);
    assert_eq!(
        revoke_response.headers().get(CACHE_CONTROL).and_then(|value| value.to_str().ok()),
        Some("no-store")
    );

    let inactive_assertion =
        signed_assertion(&client_signer, now, "client-revoke-introspect-after")?;
    let inactive_response =
        post_introspect_form(state, introspection_form(&token, &inactive_assertion)?).await?;
    assert_inactive_only(inactive_response).await?;
    Ok(())
}

// #57: RFC 7009 §2.1 — the AS "verifies whether the token was issued to the
// client making the revocation request. If this validation fails, the request
// is refused." A client must NOT be able to revoke another client's token. The
// attacker authenticates correctly AS ITSELF (databricks-mcp) — so it passes
// client-auth — but the token was issued to chat-mcp, so the revoke must be
// refused at the ownership check.
#[tokio::test]
async fn rfc7009_cross_client_revoke_is_refused() -> TestResult {
    let sts_signer = signer(10, "sts-kid")?;
    let subject_signer = signer(11, "subject-kid")?;
    let actor_signer = signer(12, "chat-mcp-actor-key-1")?;
    let chat_client = signer(13, "chat-mcp-key-1")?;
    let other_client = signer(14, "databricks-mcp-key-1")?;

    let mut config = RuntimeConfig::from_source(&ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        ("CLIENT_IDS", "chat-mcp,databricks-mcp"),
        ("OBO_STS_ISSUER", "https://sts.example"),
        ("STS_HTTP_ADDR", "127.0.0.1:8080"),
        ("GATEWAY_ACTOR_ID", "chat-mcp"),
        ("STS_TOKEN_EXCHANGE_MODE", "both"),
        ("CLIENT_AUTH_POLICY", "auto"),
        ("STS_REPLAY_BACKEND", "memory"),
        ("STS_REVOCATION_BACKEND", "memory"),
        ("LOG_LEVEL", "info"),
        ("STS_SECRETS_DIR", "/tmp/mint-sts-contract-secrets"),
        ("IDP_JWKS_FILE", "/tmp/mint-sts-contract-idp-jwks.json"),
        ("ACTOR_JWKS_FILE", "/tmp/mint-sts-contract-actor-jwks.json"),
        ("CLIENT_JWKS_FILE", "/tmp/mint-sts-contract-client-jwks.json"),
        ("OBO_STS_KEY_FILE", "/tmp/mint-sts-contract-signing-key.pem"),
        ("STS_SIGNING_PROVIDER", "file"),
        ("STS_SIGNING_KID", "sts-kid"),
        ("STS_SIGNING_ALG", "RS256"),
        ("STS_PQC_PREFERRED", "false"),
        ("STS_ALLOW_NON_PQC", "true"),
        ("STS_INBOUND_PQC_PREFERRED", "false"),
        ("STS_ALLOW_NON_PQC_INBOUND", "true"),
        ("STS_INBOUND_ASSERTION_ALGS", "RS256"),
        ("STS_SUBJECT_TOKEN_SIGNING_ALGS", "RS256"),
        (
            "TARGET_POLICY_JSON",
            r#"{"api://chat-mcp":{"allowed_scopes":["chat.read","chat.write"],"default_scopes":["chat.read"]}}"#,
        ),
    ]))
    .into_test_result("config")?;
    config.require_subject_binding = false;

    // Client JWKS trusts BOTH client keys.
    let mut client_keys = chat_client.public_jwks().keys;
    client_keys.extend(other_client.public_jwks().keys);
    let client_jwks = JwksDocument::new(client_keys);

    let state = HttpState::new(
        config,
        sts_signer,
        subject_signer.public_jwks(),
        actor_signer.public_jwks(),
        client_jwks,
        ReplayPolicy::in_memory(),
    );

    // Token minted via delegation → client_id = chat-mcp (the actor).
    let token =
        minted_delegation_token(state.clone(), &subject_signer, &actor_signer, "actor-xclient")
            .await?;
    let now = unix_now();

    // databricks-mcp authenticates correctly as itself, then tries to revoke
    // chat-mcp's token. client_id in the form matches the assertion sub, so
    // client-auth passes — the ownership check is what must refuse it.
    let other_assertion = other_client
        .sign_json_claims(&AssertionWireClaims {
            iss: "databricks-mcp".to_string(),
            sub: "databricks-mcp".to_string(),
            aud: "https://sts.example".to_string(),
            exp: now + 300,
            iat: now,
            jti: "xclient-revoke-1".to_string(),
        })
        .into_test_result("assertion")?;

    let response = post_revoke_form(
        state.clone(),
        revocation_form_for_client(&token, &other_assertion, "databricks-mcp")?,
    )
    .await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let response_body = read_json(response).await?;
    assert_eq!(response_body["error"], "invalid_client");

    // The token must still be ACTIVE — the cross-client revoke had no effect.
    let chat_assertion = signed_assertion(&chat_client, now, "xclient-introspect-after")?;
    let introspect =
        post_introspect_form(state, introspection_form(&token, &chat_assertion)?).await?;
    let introspection = read_json(introspect).await?;
    assert_eq!(introspection["active"], true);
    Ok(())
}

#[tokio::test]
async fn rfc7009_revocation_unknown_malformed_and_repeated_are_successful() -> TestResult {
    let (state, subject_signer, actor_signer, client_signer) = test_state()?;
    let token =
        minted_delegation_token(state.clone(), &subject_signer, &actor_signer, "actor-revoke-2")
            .await?;
    let now = unix_now();
    let cases = [
        ("unknown", "opaque-token".to_string()),
        ("malformed", "not-a-jwt".to_string()),
        ("valid-once", token.clone()),
        ("valid-repeat", token),
    ];

    for (name, token) in cases {
        let client_assertion =
            signed_assertion(&client_signer, now, &format!("client-revoke-nondisclosure-{name}"))?;
        let body = serde_urlencoded::to_string([
            ("token", token.as_str()),
            ("token_type_hint", "unsupported-token-type"),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", client_assertion.as_str()),
            ("client_id", "chat-mcp"),
        ])?;
        let response = post_revoke_form(state.clone(), body).await?;
        assert_eq!(response.status(), StatusCode::OK, "{name}");
    }
    Ok(())
}

#[tokio::test]
async fn rfc7009_revocation_request_validation_and_client_auth() -> TestResult {
    let (state, _, _, client_signer) = test_state()?;
    let no_auth = post_revoke_form(state.clone(), "token=opaque".to_string()).await?;
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);
    let no_auth_body = read_json(no_auth).await?;
    assert_eq!(no_auth_body["error"], "invalid_client");

    let bad_auth = post_revoke_form(
        state.clone(),
        serde_urlencoded::to_string([
            ("token", "opaque"),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", "not-a-jwt"),
            ("client_id", "chat-mcp"),
        ])?,
    )
    .await?;
    assert_eq!(bad_auth.status(), StatusCode::UNAUTHORIZED);
    let bad_auth_body = read_json(bad_auth).await?;
    assert_eq!(bad_auth_body["error"], "invalid_client");

    let now = unix_now();
    let client_assertion = signed_assertion(&client_signer, now, "client-revoke-missing-token")?;
    let missing_token = post_revoke_form(
        state.clone(),
        serde_urlencoded::to_string([
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", client_assertion.as_str()),
            ("client_id", "chat-mcp"),
        ])?,
    )
    .await?;
    assert_eq!(missing_token.status(), StatusCode::BAD_REQUEST);
    let missing_token_body = read_json(missing_token).await?;
    assert_eq!(missing_token_body["error"], "invalid_request");

    let wrong_content_type =
        post_raw_to_uri(state, "/revoke", "token=opaque", Some("application/json")).await?;
    assert_eq!(wrong_content_type.status(), StatusCode::BAD_REQUEST);
    let wrong_content_type_body = read_json(wrong_content_type).await?;
    assert_eq!(wrong_content_type_body["error"], "invalid_request");
    Ok(())
}

#[tokio::test]
async fn contract_path_bearing_issuer_sts_endpoints_are_live() -> TestResult {
    let state = path_bearing_state()?;
    let app = router(state.clone());

    let metadata_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/oauth-authorization-server/tenant1")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata = read_json(metadata_response).await?;
    assert_eq!(metadata["issuer"], "https://sts.example/tenant1");
    assert_eq!(metadata["token_endpoint"], "https://sts.example/tenant1/token");
    assert_eq!(metadata["jwks_uri"], "https://sts.example/tenant1/jwks");
    assert_eq!(metadata["introspection_endpoint"], "https://sts.example/tenant1/introspect");
    assert_eq!(metadata["revocation_endpoint"], "https://sts.example/tenant1/revoke");

    let jwks_response = app
        .clone()
        .oneshot(Request::builder().method(Method::GET).uri("/tenant1/jwks").body(Body::empty())?)
        .await?;
    assert_eq!(jwks_response.status(), StatusCode::OK);
    assert_eq!(
        jwks_response.headers().get(CACHE_CONTROL).and_then(|value| value.to_str().ok()),
        Some("public, max-age=300")
    );
    let jwks = read_json(jwks_response).await?;
    assert_eq!(jwks["keys"][0]["kid"], "sts-kid");

    let token_response =
        post_form_to_uri(state.clone(), "/tenant1/token", "grant_type=x".to_string()).await?;
    assert_ne!(token_response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        token_response.headers().get(CACHE_CONTROL).and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        token_response.headers().get(PRAGMA).and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );
    let token_error = read_json(token_response).await?;
    assert_eq!(token_error["error"], "unsupported_grant_type");

    let introspect_response =
        post_form_to_uri(state.clone(), "/tenant1/introspect", "token=x".to_string()).await?;
    assert_ne!(introspect_response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        introspect_response.headers().get(CACHE_CONTROL).and_then(|value| value.to_str().ok()),
        Some("no-store")
    );

    let revoke_response =
        post_form_to_uri(state.clone(), "/tenant1/revoke", "token=x".to_string()).await?;
    assert_ne!(revoke_response.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        revoke_response.headers().get(CACHE_CONTROL).and_then(|value| value.to_str().ok()),
        Some("no-store")
    );

    let resource_metadata_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/oauth-protected-resource/tenant1")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(resource_metadata_response.status(), StatusCode::NOT_FOUND);
    assert_no_resource_metadata_challenge(&resource_metadata_response);

    let mcp_response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/tenant1/databricks/mcp")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(mcp_response.status(), StatusCode::NOT_FOUND);
    assert_no_resource_metadata_challenge(&mcp_response);

    let root_jwks_response = router(state.clone())
        .oneshot(Request::builder().method(Method::GET).uri("/jwks").body(Body::empty())?)
        .await?;
    assert_eq!(root_jwks_response.status(), StatusCode::OK);

    let root_token_response = post_form_to_uri(state, "/token", "grant_type=x".to_string()).await?;
    assert_ne!(root_token_response.status(), StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn contract_metadata_is_public_and_get_only() -> TestResult {
    let (state, _, _, _) = test_state()?;

    let response = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/oauth-authorization-server")
                .header(AUTHORIZATION, "Bearer ignored")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::OK);

    let response = router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/.well-known/oauth-authorization-server")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("grant_type=x"))?,
        )
        .await?;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    Ok(())
}

#[tokio::test]
async fn contract_dpop_delegation_binds_token_and_returns_dpop_type() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-dpop-contract-1")?;
    let proof = dpop_proof(now, "dpop-contract-1", "POST", "https://sts.example/token?ignored=1")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])?;

    let response = post_token_form_with_dpop_values(state, body, &[&proof]).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    assert_eq!(response_body["token_type"], "DPoP");
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert!(payload["cnf"]["jkt"].as_str().is_some_and(|value| !value.is_empty()));
    assert!(payload.get("cnf_jkt").is_none());
    Ok(())
}

#[tokio::test]
async fn contract_target_require_dpop_false_keeps_bearer_delegation() -> TestResult {
    let (mut state, subject_signer, actor_signer, _) = test_state()?;
    set_chat_target_require_dpop(&mut state, false)?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-dpop-not-required")?;

    let response = post_token_form(state, delegation_form(&subject_token, &actor_token)?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    assert_eq!(response_body["token_type"], "Bearer");
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert!(payload.get("cnf").is_none());
    Ok(())
}

#[tokio::test]
async fn contract_target_require_dpop_rejects_bearer_delegation_without_burning_replay()
-> TestResult {
    let (mut state, subject_signer, actor_signer, _) = test_state()?;
    set_chat_target_require_dpop(&mut state, true)?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-dpop-required-delegation")?;
    let body = delegation_form(&subject_token, &actor_token)?;

    let rejected = post_token_form(state.clone(), body.clone()).await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let rejected_body = read_json(rejected).await?;
    assert_eq!(rejected_body["error"], "invalid_dpop_proof");
    assert_eq!(rejected_body["error_description"], "DPoP proof required for target audience");
    assert!(rejected_body.get("access_token").is_none());

    let proof = dpop_proof(now, "dpop-required-delegation", "POST", "https://sts.example/token")?;
    let accepted = post_token_form_with_dpop_values(state, body, &[&proof]).await?;
    assert_eq!(accepted.status(), StatusCode::OK);
    let accepted_body = read_json(accepted).await?;
    assert_eq!(accepted_body["token_type"], "DPoP");
    let token = accepted_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert!(payload["cnf"]["jkt"].as_str().is_some_and(|value| !value.is_empty()));
    Ok(())
}

#[tokio::test]
async fn contract_dpop_method_and_path_mismatch_are_invalid_dpop_proof() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let cases = [
        ("dpop-lowercase-htm", "post", "https://sts.example/token", "htm"),
        ("dpop-path-trailing-slash", "POST", "https://sts.example/token/", "htu"),
    ];

    for (proof_jti, htm, htu, expected_description) in cases {
        let subject_token = signed_subject_token(&subject_signer, now)?;
        let actor_token = signed_assertion(&actor_signer, now, proof_jti)?;
        let proof = dpop_proof(now, proof_jti, htm, htu)?;
        let response = post_token_form_with_dpop_values(
            state.clone(),
            delegation_form(&subject_token, &actor_token)?,
            &[&proof],
        )
        .await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{proof_jti}");
        let body = read_json(response).await?;
        assert_eq!(body["error"], "invalid_dpop_proof", "{proof_jti}");
        assert!(
            body["error_description"].as_str().unwrap_or("").contains(expected_description),
            "{proof_jti}: {body}"
        );
        assert!(body.get("access_token").is_none(), "{proof_jti}");
    }
    Ok(())
}

#[tokio::test]
async fn contract_dpop_replay_reuses_holder_key_and_jti_fail_closed() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let proof = dpop_proof(now, "dpop-contract-replay", "POST", "https://sts.example/token")?;

    for actor_jti in ["actor-dpop-replay-1", "actor-dpop-replay-2"] {
        let subject_token = signed_subject_token(&subject_signer, now)?;
        let actor_token = signed_assertion(&actor_signer, now, actor_jti)?;
        let body = serde_urlencoded::to_string([
            ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("actor_token", actor_token.as_str()),
            ("actor_token_type", JWT_TOKEN_TYPE),
            ("audience", "api://chat-mcp"),
            ("scope", "chat.read"),
        ])?;
        let response = post_token_form_with_dpop_values(state.clone(), body, &[&proof]).await?;
        if actor_jti.ends_with("-1") {
            assert_eq!(response.status(), StatusCode::OK);
        } else {
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = read_json(response).await?;
            assert_eq!(body["error"], "invalid_dpop_proof");
            assert!(body["error_description"].as_str().unwrap_or("").contains("replay"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn contract_actor_replay_is_shared_across_file_backed_replicas() -> TestResult {
    let (mut replica1, subject_signer, actor_signer, _) = test_state()?;
    let mut replica2 = replica1.clone();
    let dir = unique_test_dir("actor-shared-replay");
    replica1.replay = Arc::new(ReplayPolicy::new(
        FileReplayStore::new(&dir, 64, 1).into_test_result("replica1 replay")?,
    ));
    replica2.replay = Arc::new(ReplayPolicy::new(
        FileReplayStore::new(&dir, 64, 1).into_test_result("replica2 replay")?,
    ));
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-shared-replay")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .into_test_result("form")?;

    let first = post_token_form(replica1, body.clone()).await?;
    assert_eq!(first.status(), StatusCode::OK);
    let replay = post_token_form(replica2, body).await?;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    let body = read_json(replay).await?;
    assert_eq!(body["error"], "invalid_request");
    assert!(body["error_description"].as_str().unwrap_or("").contains("replay"));
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

#[tokio::test]
async fn contract_dpop_replay_is_shared_across_file_backed_replicas() -> TestResult {
    let (mut replica1, subject_signer, actor_signer, _) = test_state()?;
    let mut replica2 = replica1.clone();
    let dir = unique_test_dir("dpop-shared-replay");
    replica1.replay = Arc::new(ReplayPolicy::new(
        FileReplayStore::new(&dir, 64, 1).into_test_result("replica1 replay")?,
    ));
    replica2.replay = Arc::new(ReplayPolicy::new(
        FileReplayStore::new(&dir, 64, 1).into_test_result("replica2 replay")?,
    ));
    let now = unix_now();
    let proof = dpop_proof(now, "dpop-shared-replay", "POST", "https://sts.example/token")?;

    for (state, actor_jti, expected) in [
        (replica1, "actor-dpop-shared-1", StatusCode::OK),
        (replica2, "actor-dpop-shared-2", StatusCode::BAD_REQUEST),
    ] {
        let subject_token = signed_subject_token(&subject_signer, now)?;
        let actor_token = signed_assertion(&actor_signer, now, actor_jti)?;
        let body = serde_urlencoded::to_string([
            ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("actor_token", actor_token.as_str()),
            ("actor_token_type", JWT_TOKEN_TYPE),
            ("audience", "api://chat-mcp"),
            ("scope", "chat.read"),
        ])?;
        let response = post_token_form_with_dpop_values(state, body, &[&proof]).await?;
        assert_eq!(response.status(), expected);
        if expected == StatusCode::BAD_REQUEST {
            let body = read_json(response).await?;
            assert_eq!(body["error"], "invalid_dpop_proof");
            assert!(body["error_description"].as_str().unwrap_or("").contains("replay"));
        }
    }
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

#[tokio::test]
async fn contract_dpop_replay_namespace_includes_sts_issuer() -> TestResult {
    let (mut issuer_a, subject_signer, actor_signer, _) = test_state()?;
    let mut issuer_b = issuer_a.clone();
    issuer_b.config.our_issuer = "https://sts-b.example".to_string();
    let dir = unique_test_dir("dpop-issuer-scoped-replay");
    issuer_a.replay = Arc::new(ReplayPolicy::new(
        FileReplayStore::new(&dir, 64, 1).into_test_result("issuer_a replay")?,
    ));
    issuer_b.replay = Arc::new(ReplayPolicy::new(
        FileReplayStore::new(&dir, 64, 1).into_test_result("issuer_b replay")?,
    ));
    let now = unix_now();
    let dpop_jti = "dpop-issuer-scoped-replay";
    let subject_token = signed_subject_token(&subject_signer, now)?;

    for (state, actor_jti, issuer) in [
        (issuer_a, "actor-dpop-issuer-a", "https://sts.example"),
        (issuer_b, "actor-dpop-issuer-b", "https://sts-b.example"),
    ] {
        let actor_token =
            signed_assertion_for_audience(&actor_signer, now, actor_jti, 300, issuer)?;
        let proof = dpop_proof(now, dpop_jti, "POST", &format!("{issuer}/token"))?;
        let response = post_token_form_with_dpop_values(
            state,
            delegation_form(&subject_token, &actor_token)?,
            &[&proof],
        )
        .await?;
        assert_eq!(response.status(), StatusCode::OK, "{issuer}");
    }

    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

#[tokio::test]
async fn contract_dpop_duplicate_or_malformed_header_is_invalid_dpop_proof() -> TestResult {
    let (state, _, _, _) = test_state()?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", "bad-subject"),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", "bad-actor"),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
    ])?;
    let proof = dpop_proof(unix_now(), "dpop-duplicate", "POST", "https://sts.example/token")?;
    let response =
        post_token_form_with_dpop_values(state.clone(), body.clone(), &[&proof, &proof]).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body_json = read_json(response).await?;
    assert_eq!(body_json["error"], "invalid_dpop_proof");

    let response = post_token_form_with_dpop_values(state, body, &["not.a.jwt"]).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body_json = read_json(response).await?;
    assert_eq!(body_json["error"], "invalid_dpop_proof");
    Ok(())
}

fn unique_test_dir(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("sts-http-{label}-{}", std::process::id()))
}

#[tokio::test]
async fn contract_delegation_token_matches_rust_contract_wire_shape() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-contract-1")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state.clone(), body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(CACHE_CONTROL).and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        response.headers().get(PRAGMA).and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );
    let response_body = read_json(response).await?;
    assert_eq!(response_body["issued_token_type"], ACCESS_TOKEN_TYPE);
    assert_eq!(response_body["token_type"], "Bearer");
    assert_eq!(response_body["scope"], "chat.read");

    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let header = jwt_segment(token, 0)?;
    let payload = jwt_segment(token, 1)?;
    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["kid"], "sts-kid");
    assert_eq!(payload["iss"], "https://sts.example");
    assert_eq!(payload["sub"], "alice@example.com");
    assert_eq!(payload["aud"], "api://chat-mcp");
    assert_eq!(payload["client_id"], "chat-mcp");
    assert_eq!(payload["act"], json!({"sub": "chat-mcp"}));
    assert!(payload.get("cnf").is_none());
    assert!(payload.get("auth_time").is_none());
    assert!(payload.get("acr").is_none());
    assert!(payload.get("amr").is_none());
    Ok(())
}

#[tokio::test]
async fn contract_delegation_preserves_sanitized_nested_prior_act_chain() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token_with_act(
        &subject_signer,
        now,
        json!({
            "sub": "gateway",
            "iss": "https://gateway.example",
            "exp": now + 500,
            "aud": "api://leak",
            "iat": now,
            "act": {
                "sub": "edge-router",
                "iss": "https://router.example",
                "scope": "leak"
            }
        }),
    )?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-prior-act-preserve")?;

    let response =
        post_token_form(state.clone(), delegation_form(&subject_token, &actor_token)?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert_eq!(
        payload["act"],
        json!({
            "sub": "chat-mcp",
            "act": {
                "sub": "gateway",
                "iss": "https://gateway.example",
                "act": {
                    "sub": "edge-router",
                    "iss": "https://router.example"
                }
            }
        })
    );
    Ok(())
}

#[tokio::test]
async fn contract_malformed_prior_act_does_not_burn_actor_replay() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let actor_token = signed_assertion(&actor_signer, now, "actor-prior-act-retry")?;

    let rejected_subject =
        signed_subject_token_with_act(&subject_signer, now, json!("not-a-dict"))?;
    let rejected =
        post_token_form(state.clone(), delegation_form(&rejected_subject, &actor_token)?).await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let body = read_json(rejected).await?;
    assert_eq!(body["error"], "invalid_request");
    assert!(body["error_description"].as_str().unwrap_or("").contains("malformed prior act claim"));
    assert!(body.get("access_token").is_none());

    let accepted_subject =
        signed_subject_token_with_act(&subject_signer, now, json!({"sub": "gateway"}))?;
    let accepted =
        post_token_form(state.clone(), delegation_form(&accepted_subject, &actor_token)?).await?;
    assert_eq!(
        accepted.status(),
        StatusCode::OK,
        "failed prior-act gate must not record actor replay state"
    );
    let response_body = read_json(accepted).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert_eq!(payload["act"], json!({"sub": "chat-mcp", "act": {"sub": "gateway"}}));
    Ok(())
}

#[tokio::test]
async fn contract_prior_act_chain_rejects_missing_sub_and_excessive_depth() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let cases = [
        (
            "actor-prior-act-missing-sub",
            json!({"iss": "https://gateway.example"}),
            "malformed prior act claim",
        ),
        ("actor-prior-act-empty-sub", json!({"sub": ""}), "malformed prior act claim"),
        (
            "actor-prior-act-too-deep",
            {
                let mut deep = json!({"sub": "a0"});
                for idx in 1..=15 {
                    deep = json!({"sub": format!("a{idx}"), "act": deep});
                }
                deep
            },
            "act delegation chain too deep",
        ),
    ];

    for (actor_jti, prior_act, expected_description) in cases {
        let subject_token = signed_subject_token_with_act(&subject_signer, now, prior_act)?;
        let actor_token = signed_assertion(&actor_signer, now, actor_jti)?;
        let response =
            post_token_form(state.clone(), delegation_form(&subject_token, &actor_token)?).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{actor_jti}");
        let body = read_json(response).await?;
        assert_eq!(body["error"], "invalid_request", "{actor_jti}");
        assert!(
            body["error_description"].as_str().unwrap_or("").contains(expected_description),
            "{actor_jti}: {body}"
        );
        assert!(body.get("access_token").is_none(), "{actor_jti}");
    }
    Ok(())
}

#[tokio::test]
async fn contract_may_act_allows_matching_actor_and_does_not_burn_replay_on_failure() -> TestResult
{
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let actor_token = signed_assertion(&actor_signer, now, "actor-may-act-retry")?;

    let rejected_subject =
        signed_subject_token_with_may_act(&subject_signer, now, json!({"sub": "other-actor"}))?;
    let rejected =
        post_token_form(state.clone(), delegation_form(&rejected_subject, &actor_token)?).await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let body = read_json(rejected).await?;
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("may_act does not authorize this actor")
    );

    let accepted_subject =
        signed_subject_token_with_may_act(&subject_signer, now, json!({"sub": "chat-mcp"}))?;
    let accepted =
        post_token_form(state.clone(), delegation_form(&accepted_subject, &actor_token)?).await?;
    assert_eq!(
        accepted.status(),
        StatusCode::OK,
        "failed may_act gate must not record actor replay state"
    );
    let response_body = read_json(accepted).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert_eq!(payload["act"], json!({"sub": "chat-mcp"}));
    Ok(())
}

#[tokio::test]
async fn contract_may_act_rejects_malformed_empty_and_issuer_mismatch() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let cases = [
        ("actor-may-act-empty", json!({}), "may_act present but empty"),
        ("actor-may-act-string", json!("chat-mcp"), "may_act must be a JSON object"),
        ("actor-may-act-array", json!([{"sub": "chat-mcp"}]), "may_act must be a JSON object"),
        ("actor-may-act-null-sub", json!({"sub": null}), "may_act does not authorize this actor"),
        (
            "actor-may-act-issuer",
            json!({"sub": "chat-mcp", "iss": "other-issuer"}),
            "may_act issuer does not match this actor",
        ),
    ];

    for (actor_jti, may_act, expected_description) in cases {
        let subject_token = signed_subject_token_with_may_act(&subject_signer, now, may_act)?;
        let actor_token = signed_assertion(&actor_signer, now, actor_jti)?;
        let response =
            post_token_form(state.clone(), delegation_form(&subject_token, &actor_token)?).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{actor_jti}");
        let body = read_json(response).await?;
        assert_eq!(body["error"], "invalid_request", "{actor_jti}");
        assert!(
            body["error_description"].as_str().unwrap_or("").contains(expected_description),
            "{actor_jti}: {body}"
        );
        assert!(body.get("access_token").is_none(), "{actor_jti}");
    }
    Ok(())
}

#[tokio::test]
async fn contract_auth_context_claims_carry_from_subject_token_when_present() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token_with_auth_context(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-auth-context-present")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state.clone(), body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert_eq!(payload["auth_time"], now - 120);
    assert_eq!(payload["acr"], "urn:mace:incommon:iap:silver");
    assert_eq!(payload["amr"], json!(["mfa", "otp"]));

    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-auth-context-absent")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert!(payload.get("auth_time").is_none());
    assert!(payload.get("acr").is_none());
    assert!(payload.get("amr").is_none());
    Ok(())
}

#[tokio::test]
async fn contract_delegation_lifetime_is_capped_by_subject_and_actor_exp() -> TestResult {
    let (mut state, subject_signer, actor_signer, client_signer) = test_state()?;
    let now = unix_now();

    let subject_limited_token = signed_subject_token_with_exp_delta(&subject_signer, now, 30)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-lifetime-subject-cap")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_limited_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state.clone(), body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    let exp = payload["exp"].as_i64().into_test_result("exp")?;
    assert!(exp <= now + 30, "subject exp must cap minted token exp");
    assert_expires_in_matches_payload_lifetime(&response_body, &payload)?;

    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_limited_token =
        signed_assertion_with_exp_delta(&actor_signer, now, "actor-lifetime-actor-cap", 40)?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_limited_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state.clone(), body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    let exp = payload["exp"].as_i64().into_test_result("exp")?;
    assert!(exp <= now + 40, "actor exp must cap delegated token exp");
    assert_expires_in_matches_payload_lifetime(&response_body, &payload)?;

    let mut ttl_limited_state = state.clone();
    ttl_limited_state.config.scoped_token_ttl = 25;
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-lifetime-ttl-cap")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(ttl_limited_state, body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    let exp = payload["exp"].as_i64().into_test_result("exp")?;
    let iat = payload["iat"].as_i64().into_test_result("iat")?;
    assert!(exp <= iat + 25, "configured TTL must cap delegated token exp");
    assert_expires_in_matches_payload_lifetime(&response_body, &payload)?;

    state.config.token_exchange_mode = TokenExchangeMode::Impersonation;
    allow_impersonation_anywhere(&mut state, "chat-mcp");
    let subject_limited_token = signed_subject_token_with_exp_delta(&subject_signer, now, 35)?;
    let client_assertion =
        signed_assertion(&client_signer, now, "client-lifetime-impersonation-subject-cap")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_limited_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("client_id", "chat-mcp"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion.as_str()),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    let exp = payload["exp"].as_i64().into_test_result("exp")?;
    assert!(exp <= now + 35, "subject exp must cap impersonation token exp");
    assert!(payload.get("act").is_none(), "impersonation must omit act");
    assert_expires_in_matches_payload_lifetime(&response_body, &payload)?;
    Ok(())
}

#[tokio::test]
async fn contract_delegation_rejects_zero_lifetime_issued_token() -> TestResult {
    let (state, subject_signer, actor_signer, _client_signer) = test_state()?;
    let now = unix_now();
    let exhausted_subject = signed_subject_token_with_exp_delta(&subject_signer, now, 0)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-lifetime-zero-delegation")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", exhausted_subject.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("issued token lifetime exhausted"),
    );
    Ok(())
}

#[tokio::test]
async fn contract_impersonation_rejects_zero_lifetime_issued_token() -> TestResult {
    let (mut state, subject_signer, _actor_signer, client_signer) = test_state()?;
    state.config.token_exchange_mode = TokenExchangeMode::Impersonation;
    allow_impersonation_anywhere(&mut state, "chat-mcp");
    let now = unix_now();
    let exhausted_subject = signed_subject_token_with_exp_delta(&subject_signer, now, 0)?;
    let client_assertion = signed_assertion(&client_signer, now, "client-lifetime-zero-imp")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", exhausted_subject.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("client_id", "chat-mcp"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion.as_str()),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("issued token lifetime exhausted"),
    );
    Ok(())
}

#[tokio::test]
async fn contract_requested_token_type_matches_rust_contract() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;

    let access_token_actor = signed_assertion(&actor_signer, now, "actor-rtt-access-token")?;
    let access_token_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", access_token_actor.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("requested_token_type", ACCESS_TOKEN_TYPE),
    ])
    .into_test_result("form")?;
    let response = post_token_form(state.clone(), access_token_body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    assert_eq!(body["issued_token_type"], ACCESS_TOKEN_TYPE);

    let saml_actor = signed_assertion(&actor_signer, now, "actor-rtt-saml")?;
    let saml_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", saml_actor.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("requested_token_type", "urn:ietf:params:oauth:token-type:saml2"),
    ])
    .into_test_result("form")?;
    let response = post_token_form(state.clone(), saml_body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("unsupported requested_token_type")
    );

    let jwt_actor = signed_assertion(&actor_signer, now, "actor-rtt-jwt")?;
    let jwt_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", jwt_actor.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("requested_token_type", JWT_TOKEN_TYPE),
    ])
    .into_test_result("form")?;
    let response = post_token_form(state, jwt_body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("unsupported requested_token_type")
    );
    Ok(())
}

#[tokio::test]
async fn contract_impersonation_omits_act_claim() -> TestResult {
    let (mut state, subject_signer, _, client_signer) = test_state()?;
    state.config.token_exchange_mode = TokenExchangeMode::Impersonation;
    allow_impersonation_anywhere(&mut state, "chat-mcp");
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let client_assertion = signed_assertion(&client_signer, now, "client-contract-1")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert_eq!(payload["sub"], "alice@example.com");
    assert_eq!(payload["client_id"], "chat-mcp");
    assert!(payload.get("act").is_none(), "impersonation must omit act");
    Ok(())
}

// RFC 8693 §4.4: a `may_act` claim in the subject token names the party the
// subject authorized to act on its behalf. In impersonation the acting party is
// the authenticated client, so a client NOT named by `may_act` must be rejected
// rather than silently allowed.
#[tokio::test]
async fn contract_impersonation_rejects_client_not_authorized_by_may_act() -> TestResult {
    let (mut state, subject_signer, _, client_signer) = test_state()?;
    state.config.token_exchange_mode = TokenExchangeMode::Impersonation;
    allow_impersonation_anywhere(&mut state, "chat-mcp");
    let now = unix_now();
    // Subject authorizes only "other-actor"; the requesting client is "chat-mcp".
    let subject_token =
        signed_subject_token_with_may_act(&subject_signer, now, json!({"sub": "other-actor"}))?;
    let client_assertion = signed_assertion(&client_signer, now, "client-may-act-denied")?;

    let response =
        post_token_form(state, impersonation_form(&subject_token, &client_assertion)?).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response_body = read_json(response).await?;
    assert_eq!(response_body["error"], "invalid_request");
    assert!(
        response_body["error_description"]
            .as_str()
            .unwrap_or("")
            .contains("may_act does not authorize this actor")
    );
    assert!(response_body.get("access_token").is_none(), "no token must leak on rejection");
    Ok(())
}

// The complementary allow case: when `may_act` names the requesting client, the
// impersonation exchange succeeds.
#[tokio::test]
async fn contract_impersonation_allows_client_authorized_by_may_act() -> TestResult {
    let (mut state, subject_signer, _, client_signer) = test_state()?;
    state.config.token_exchange_mode = TokenExchangeMode::Impersonation;
    allow_impersonation_anywhere(&mut state, "chat-mcp");
    let now = unix_now();
    // Subject authorizes exactly the requesting client "chat-mcp".
    let subject_token =
        signed_subject_token_with_may_act(&subject_signer, now, json!({"sub": "chat-mcp"}))?;
    let client_assertion = signed_assertion(&client_signer, now, "client-may-act-allowed")?;

    let response =
        post_token_form(state, impersonation_form(&subject_token, &client_assertion)?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert_eq!(payload["sub"], "alice@example.com");
    assert_eq!(payload["client_id"], "chat-mcp");
    assert!(payload.get("act").is_none(), "impersonation must omit act");
    Ok(())
}

#[tokio::test]
async fn contract_both_mode_dispatches_by_actor_token_presence() -> TestResult {
    let (mut state, subject_signer, actor_signer, client_signer) = test_state()?;
    state.config.token_exchange_mode = TokenExchangeMode::Both;
    let now = unix_now();

    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-both-dispatch-delegation")?;
    let delegation_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state.clone(), delegation_body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert_eq!(payload["act"], json!({"sub": "chat-mcp"}));

    let mut impersonation_state = state.clone();
    allow_impersonation_anywhere(&mut impersonation_state, "chat-mcp");
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let client_assertion =
        signed_assertion(&client_signer, now, "client-both-dispatch-impersonation")?;
    let impersonation_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(impersonation_state.clone(), impersonation_body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert_eq!(payload["client_id"], "chat-mcp");
    assert!(payload.get("act").is_none(), "impersonation must omit act");

    let subject_token = signed_subject_token(&subject_signer, now)?;
    let client_assertion = signed_assertion(&client_signer, now, "client-both-empty-actor-token")?;
    let malformed_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
        ("actor_token", ""),
    ])
    .into_test_result("form")?;

    let response = post_token_form(impersonation_state, malformed_body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(body["error_description"], "actor_token required for delegation");
    assert!(
        body.get("access_token").is_none(),
        "malformed delegation-shaped request must not mint an impersonation token"
    );
    Ok(())
}

#[tokio::test]
async fn contract_dpop_impersonation_binds_token_without_act_claim() -> TestResult {
    let (mut state, subject_signer, _, client_signer) = test_state()?;
    state.config.token_exchange_mode = TokenExchangeMode::Impersonation;
    allow_impersonation_anywhere(&mut state, "chat-mcp");
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let client_assertion = signed_assertion(&client_signer, now, "client-dpop-contract-1")?;
    let proof =
        dpop_proof(now, "dpop-impersonation-contract-1", "POST", "https://sts.example/token")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])?;

    let response = post_token_form_with_dpop_values(state, body, &[&proof]).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    assert_eq!(response_body["token_type"], "DPoP");
    let token = response_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert_eq!(payload["sub"], "alice@example.com");
    assert_eq!(payload["client_id"], "chat-mcp");
    assert!(payload.get("act").is_none(), "impersonation must omit act");
    assert!(payload["cnf"]["jkt"].as_str().is_some_and(|value| !value.is_empty()));
    Ok(())
}

#[tokio::test]
async fn contract_target_require_dpop_rejects_bearer_impersonation_without_burning_replay()
-> TestResult {
    let (mut state, subject_signer, _, client_signer) = test_state()?;
    state.config.token_exchange_mode = TokenExchangeMode::Impersonation;
    allow_impersonation_anywhere(&mut state, "chat-mcp");
    set_chat_target_require_dpop(&mut state, true)?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let client_assertion =
        signed_assertion(&client_signer, now, "client-dpop-required-impersonation")?;
    let body = impersonation_form(&subject_token, &client_assertion)?;

    let rejected = post_token_form(state.clone(), body.clone()).await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let rejected_body = read_json(rejected).await?;
    assert_eq!(rejected_body["error"], "invalid_dpop_proof");
    assert_eq!(rejected_body["error_description"], "DPoP proof required for target audience");
    assert!(rejected_body.get("access_token").is_none());

    let proof =
        dpop_proof(now, "dpop-required-impersonation", "POST", "https://sts.example/token")?;
    let accepted = post_token_form_with_dpop_values(state, body, &[&proof]).await?;
    assert_eq!(accepted.status(), StatusCode::OK);
    let accepted_body = read_json(accepted).await?;
    assert_eq!(accepted_body["token_type"], "DPoP");
    let token = accepted_body["access_token"].as_str().into_test_result("access token")?;
    let payload = jwt_segment(token, 1)?;
    assert!(payload.get("act").is_none(), "impersonation must omit act");
    assert!(payload["cnf"]["jkt"].as_str().is_some_and(|value| !value.is_empty()));
    Ok(())
}

#[tokio::test]
async fn contract_impersonation_policy_rejects_wrong_target_and_subject() -> TestResult {
    let (mut state, subject_signer, _, client_signer) = test_state()?;
    state.config.token_exchange_mode = TokenExchangeMode::Impersonation;
    state.config.impersonation_policy.clients.insert(
        "chat-mcp".to_string(),
        ImpersonationPolicyEntry {
            targets: ImpersonationSelector::Values(["api://other".to_string()].into()),
            subjects: ImpersonationSelector::Any,
        },
    );
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let client_assertion = signed_assertion(&client_signer, now, "client-wrong-target")?;
    let wrong_target_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state.clone(), wrong_target_body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_target");

    state.config.impersonation_policy.clients.insert(
        "chat-mcp".to_string(),
        ImpersonationPolicyEntry {
            targets: ImpersonationSelector::Any,
            subjects: ImpersonationSelector::Values(["allowed@example.com".to_string()].into()),
        },
    );
    let client_assertion = signed_assertion(&client_signer, now, "client-wrong-subject")?;
    let wrong_subject_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state, wrong_subject_body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    Ok(())
}

#[tokio::test]
async fn contract_client_assertion_jti_is_not_burned_by_late_target_failure() -> TestResult {
    let (state, subject_signer, actor_signer, client_signer) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let client_assertion = signed_assertion(&client_signer, now, "client-late-target-retry")?;

    let form = |actor_jti: &str, audience: &str| -> TestResult<String> {
        let actor_token = signed_assertion(&actor_signer, now, actor_jti)?;
        serde_urlencoded::to_string([
            ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("actor_token", actor_token.as_str()),
            ("actor_token_type", JWT_TOKEN_TYPE),
            ("audience", audience),
            ("scope", "chat.read"),
            ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            ("client_assertion", client_assertion.as_str()),
            ("client_id", "chat-mcp"),
        ])
        .into_test_result("form")
    };

    let rejected =
        post_token_form(state.clone(), form("actor-late-target-reject", "api://evil")?).await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let body = read_json(rejected).await?;
    assert_eq!(body["error"], "invalid_target");

    let accepted =
        post_token_form(state.clone(), form("actor-late-target-success", "api://chat-mcp")?)
            .await?;
    assert_eq!(accepted.status(), StatusCode::OK);

    let replay =
        post_token_form(state, form("actor-late-target-replay", "api://chat-mcp")?).await?;
    assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    let body = read_json(replay).await?;
    assert_eq!(body["error"], "invalid_client");
    assert_eq!(body["error_description"].as_str().unwrap_or(""), "client authentication failed");
    Ok(())
}

#[tokio::test]
async fn invalid_target_description_does_not_reflect_requested_target() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-sensitive-target-reject")?;
    let sensitive_target = "api://tenant-secret-target-12345";
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", sensitive_target),
        ("scope", "chat.read"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_target");
    let description = body["error_description"].as_str().unwrap_or("");
    assert!(description.contains("unknown or not permitted"));
    assert!(!description.contains(sensitive_target));
    assert!(!description.contains("tenant-secret-target"));
    Ok(())
}

#[tokio::test]
async fn contract_unexpected_signing_failure_is_clean_server_error() -> TestResult {
    let (mut state, subject_signer, actor_signer, _) = test_state()?;
    state.signer = std::sync::Arc::new(FailingSigner { jwks: state.signer.public_jwks() });
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-clean-server-error")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .into_test_result("form")?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response.headers().get(CACHE_CONTROL).and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        response.headers().get(PRAGMA).and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );
    let body = read_json(response).await?;
    assert_eq!(body, json!({"error": "server_error", "error_description": "internal error"}));
    assert!(
        !body.to_string().contains("internal detail"),
        "server_error must not disclose backend signing detail"
    );
    Ok(())
}

#[tokio::test]
async fn contract_token_errors_are_oauth_json_and_no_store() -> TestResult {
    let (state, _, _, _) = test_state()?;
    let body = serde_urlencoded::to_string([("grant_type", "bad")])?;
    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response.headers().get(CACHE_CONTROL).and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        response.headers().get(PRAGMA).and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );
    let body = read_json(response).await?;
    assert_eq!(body["error"], "unsupported_grant_type");
    assert!(body["error_description"].as_str().unwrap_or("").contains(TOKEN_EXCHANGE_GRANT_TYPE));
    Ok(())
}

// Regression test for bug #150: actor assertion with iss/sub NOT in ACTOR_IDS must be rejected.
// The configured ACTOR_IDS is "chat-mcp"; an actor asserting iss=sub="evil-actor" must get 401.
// Before the fix, `_expected_issuer` discards the issuer check result and only `iss == sub` is
// verified (which passes for self-issued assertions), allowing any key in the JWKS file to act.
#[tokio::test]
async fn bug_150_actor_iss_not_in_actor_ids_is_rejected() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;

    // Actor assertion signed with the registered key, but claiming iss/sub = "evil-actor"
    // (not in ACTOR_IDS which is "chat-mcp"). Should be rejected as invalid_client.
    let evil_actor_assertion = actor_signer.sign_json_claims(&AssertionWireClaims {
        iss: "evil-actor".to_string(),
        sub: "evil-actor".to_string(),
        aud: "https://sts.example".to_string(),
        exp: now + 300,
        iat: now,
        jti: "bug-150-evil-jti".to_string(),
    })?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", evil_actor_assertion.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])?;

    let response = post_token_form(state, body).await?;
    // RFC 8693 §2.2.2: actor_token invalid or policy-unacceptable is invalid_request.
    assert_eq!(
        response.status(),
        StatusCode::BAD_REQUEST,
        "actor with iss/sub not in ACTOR_IDS must be rejected with 400"
    );
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request", "must be invalid_request for actor failure");
    Ok(())
}

// Regression test for #158 (RFC 8693 §2.1): when the client omits `scope` AND the
// target has allowed_scopes but no default_scopes, the AS MUST fall back to the
// target's default grant (its allowed_scopes) — NOT reject with invalid_scope.
#[tokio::test]
async fn contract_absent_scope_falls_back_to_target_allowed_scopes() -> TestResult {
    let (mut state, _, subject_signer, actor_signer, _) = test_state_with_sts_signer()?;
    // Remove default_scopes from the target so the only fallback is allowed_scopes.
    if let Some(policy) = state.config.target_policy.targets.get_mut("api://chat-mcp") {
        policy.default_scopes.clear();
    }
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "no-scope-jti")?;

    // delegation form WITHOUT a scope parameter
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
    ])?;

    let response = post_token_form(state, body).await?;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "absent scope with no default_scopes must fall back to allowed_scopes, not invalid_scope (#158)"
    );
    let json = read_json(response).await?;
    let scope = json["scope"].as_str().into_test_result("scope in response")?;
    // Falls back to the target's allowed grant (chat.read chat.write), intersected
    // with the subject token's scopes (chat.read chat.write) → non-empty.
    assert!(!scope.is_empty(), "minted token must carry the fallback scope");
    Ok(())
}

// #216: RFC 8693 §2.2.1 — "if either the subject_token or actor_token are invalid
// for any reason … the value of the error parameter MUST be the invalid_request
// error code." A subject token with the wrong audience (or expired) is "invalid",
// so the error MUST be invalid_request, not invalid_grant.
#[tokio::test]
async fn rfc8693_invalid_subject_token_audience_returns_invalid_request() -> TestResult {
    let (state, subject_signer, actor_signer, _client_signer) = test_state()?;
    let now = unix_now();
    // subject token signed correctly but with the WRONG audience.
    let bad_subject = subject_signer
        .sign_json_claims(&SubjectWireClaims {
            iss: "https://issuer.example/oauth2/default".to_string(),
            sub: "alice@example.com".to_string(),
            aud: "api://not-the-expected-audience".to_string(),
            scope: "chat.read".to_string(),
            exp: now + 600,
            iat: now,
        })
        .into_test_result("subject token")?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-216-aud")?;

    let response = post_token_form(state, delegation_form(&bad_subject, &actor_token)?).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response_body = read_json(response).await?;
    assert_eq!(response_body["error"], "invalid_request");
    Ok(())
}

#[tokio::test]
async fn rfc8693_malformed_subject_token_error_is_generic() -> TestResult {
    let (state, _subject_signer, actor_signer, _client_signer) = test_state()?;
    let now = unix_now();
    let actor_token = signed_assertion(&actor_signer, now, "actor-301-malformed-subject")?;

    let response = post_token_form(state, delegation_form("not.a.jwt", &actor_token)?).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response_body = read_json(response).await?;
    assert_eq!(response_body["error"], "invalid_request");
    assert_eq!(response_body["error_description"], "subject_token is malformed or invalid");
    let description =
        response_body["error_description"].as_str().into_test_result("error_description")?;
    assert!(!description.contains("compact JWS"));
    assert!(!description.contains("header encoding"));
    assert!(!description.contains("Invalid last symbol"));
    Ok(())
}

#[tokio::test]
async fn rfc8693_expired_subject_token_returns_invalid_request() -> TestResult {
    let (state, subject_signer, actor_signer, _client_signer) = test_state()?;
    let now = unix_now();
    // subject token already expired (exp in the past, beyond leeway).
    let expired_subject = signed_subject_token_with_exp_delta(&subject_signer, now, -3600)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-216-exp")?;

    let response = post_token_form(state, delegation_form(&expired_subject, &actor_token)?).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let response_body = read_json(response).await?;
    assert_eq!(response_body["error"], "invalid_request");
    Ok(())
}
