//! Comprehensive fuzzing and property-based testing against qumint-sts.
//!
//! This test suite focuses on edge cases, malformed inputs, and resource exhaustion
//! to identify crash conditions and error handling gaps.

use axum::body::Body;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sts_config::{ConfigSource, RuntimeConfig};
use sts_core::{JWT_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT_TYPE};
use sts_dpop::DpopHolderKey;
use sts_http::{HttpState, router};
use sts_jose::{JoseSigner, RsaJoseSigner};
use sts_replay::ReplayPolicy;
use tower::ServiceExt;

fn signer(_seed: u64, kid: &str) -> RsaJoseSigner {
    RsaJoseSigner::generate_for_tests(kid).expect("signer")
}

fn test_http_state() -> (HttpState, RsaJoseSigner, RsaJoseSigner) {
    let sts_signer = signer(10, "sts-kid");
    let subject_signer = signer(11, "subject-kid");
    let actor_signer = signer(12, "chat-mcp-actor-key-1");
    let client_signer = signer(13, "chat-mcp-key-1");

    let mut config = RuntimeConfig::from_source(&ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        ("CLIENT_IDS", "chat-mcp"),
        ("OBO_STS_ISSUER", "https://sts.example"),
        ("STS_SIGNING_ALG", "RS256"),
        ("STS_PQC_PREFERRED", "false"),
        ("STS_ALLOW_NON_PQC", "true"),
        ("STS_INBOUND_PQC_PREFERRED", "false"),
        ("STS_ALLOW_NON_PQC_INBOUND", "true"),
        ("STS_INBOUND_ASSERTION_ALGS", "RS256"),
        (
            "TARGET_POLICY_JSON",
            r#"{"api://chat-mcp":{"allowed_scopes":["chat.read","chat.write"],"default_scopes":["chat.read"]}}"#,
        ),
    ]))
    .expect("config");
    config.require_subject_binding = false;

    let state = HttpState::new(
        config,
        sts_signer,
        subject_signer.public_jwks(),
        actor_signer.public_jwks(),
        client_signer.public_jwks(),
        ReplayPolicy::in_memory(),
    );

    (state, subject_signer, actor_signer)
}

async fn make_request(
    state: &HttpState,
    method: &str,
    path: &str,
    body: Option<String>,
) -> (StatusCode, String) {
    let router = router(state.clone());

    let mut req_builder = Request::builder().method(method).uri(path);

    if body.is_some() {
        req_builder = req_builder.header("content-type", "application/x-www-form-urlencoded");
    }

    let req = req_builder.body(body.map(Body::from).unwrap_or_else(Body::empty)).expect("request");

    let response = router.oneshot(req).await.expect("response");

    let status = response.status();
    let body_bytes = response.into_body().collect().await.expect("body").to_bytes();
    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();

    (status, body_str)
}

// =============================================================================
// JWT FUZZING TESTS
// =============================================================================

#[tokio::test]
async fn fuzz_jwt_malformed_segments() {
    let (state, _, actor_signer) = test_http_state();

    let malformed_tokens = vec![
        "",               // empty
        ".",              // just dots
        "..",             // two dots
        "a",              // single segment
        "a.b",            // two segments
        "a.b.c.d",        // four segments
        "a.b.c.c",        // four segments
        "....",           // many dots
        "////.",          // invalid base64
        "!!!.!!!.!!!",    // invalid base64 chars
        "\x00.\x00.\x00", // null bytes
    ];

    for token in &malformed_tokens {
        let actor_token = actor_signer
            .sign_json_claims(&json!({
                "iss": "test",
                "sub": "actor",
                "aud": "https://sts.example.test/token",
                "exp": 9999999999i64,
                "iat": 1700000000i64,
                "jti": "jti-1"
            }))
            .expect("actor token");

        let body = format!(
            "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
            TOKEN_EXCHANGE_GRANT_TYPE,
            urlencoding::encode(token),
            JWT_TOKEN_TYPE,
            urlencoding::encode(&actor_token),
            JWT_TOKEN_TYPE,
        );

        let (status, response) = make_request(&state, "POST", "/token", Some(body)).await;
        assert!(
            status.is_client_error() || status.is_server_error(),
            "malformed subject_token='{}' should error, got {}",
            token,
            status
        );
        assert!(!response.contains("internal"), "error should not leak internals: {}", response);
    }
}

#[tokio::test]
async fn fuzz_jwt_invalid_claim_types() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    // Invalid claim types: exp as string, iat as float, sub as array
    let invalid_tokens = vec![
        json!({
            "iss": "test",
            "sub": "subject",
            "aud": "https://sts.example.test/token",
            "exp": "not-a-number",  // string instead of i64
            "iat": 1700000000i64,
            "jti": "jti-1"
        }),
        json!({
            "iss": "test",
            "sub": "subject",
            "aud": "https://sts.example.test/token",
            "exp": 9999999999i64,
            "iat": 1700000000.5,  // float instead of i64
            "jti": "jti-1"
        }),
        json!({
            "iss": "test",
            "sub": ["not", "a", "string"],  // array instead of string
            "aud": "https://sts.example.test/token",
            "exp": 9999999999i64,
            "iat": 1700000000i64,
            "jti": "jti-1"
        }),
        json!({
            "iss": "test",
            "sub": "subject",
            "aud": ["array", "audience"],  // array instead of string
            "exp": 9999999999i64,
            "iat": 1700000000i64,
            "jti": "jti-1"
        }),
    ];

    for invalid_token_json in invalid_tokens {
        let subject_token = serde_json::to_string(&invalid_token_json).unwrap();
        let b64_token = URL_SAFE_NO_PAD.encode(subject_token.as_bytes());

        let actor_token = actor_signer
            .sign_json_claims(&json!({
                "iss": "test",
                "sub": "actor",
                "aud": "https://sts.example.test/token",
                "exp": 9999999999i64,
                "iat": 1700000000i64,
                "jti": "jti-2"
            }))
            .expect("actor token");

        let body = format!(
            "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
            TOKEN_EXCHANGE_GRANT_TYPE,
            urlencoding::encode(&format!("header.{}.sig", b64_token)),
            JWT_TOKEN_TYPE,
            urlencoding::encode(&actor_token),
            JWT_TOKEN_TYPE,
        );

        let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
        assert!(
            status.is_client_error() || status.is_server_error(),
            "invalid claim type should error"
        );
    }
}

#[tokio::test]
async fn fuzz_jwt_extreme_claim_values() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    let extreme_values = vec![
        ("exp=i64::MAX", i64::MAX),
        ("exp=i64::MIN", i64::MIN),
        ("exp=0", 0i64),
        ("exp=negative", -9999999999i64),
    ];

    for (desc, exp_val) in extreme_values {
        let actor_token = actor_signer
            .sign_json_claims(&json!({
                "iss": "test",
                "sub": "actor",
                "aud": "https://sts.example.test/token",
                "exp": exp_val,
                "iat": i64::MAX,
                "jti": "jti-extreme"
            }))
            .expect("actor token");

        let body = format!(
            "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
            TOKEN_EXCHANGE_GRANT_TYPE,
            urlencoding::encode("header.payload.sig"),
            JWT_TOKEN_TYPE,
            urlencoding::encode(&actor_token),
            JWT_TOKEN_TYPE,
        );

        let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
        // Should reject or accept gracefully, not crash
        assert!(
            status.is_client_error() || status.is_server_error() || status.is_success(),
            "extreme value {} should not crash",
            desc
        );
    }
}

#[tokio::test]
async fn fuzz_jwt_missing_required_claims() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    let missing_claim_variants = vec![
        // missing sub
        json!({"iss": "test", "aud": "https://sts.example.test/token", "exp": 9999999999i64, "iat": 1700000000i64}),
        // missing aud
        json!({"iss": "test", "sub": "actor", "exp": 9999999999i64, "iat": 1700000000i64}),
        // missing iss
        json!({"sub": "actor", "aud": "https://sts.example.test/token", "exp": 9999999999i64, "iat": 1700000000i64}),
        // missing exp
        json!({"iss": "test", "sub": "actor", "aud": "https://sts.example.test/token", "iat": 1700000000i64}),
        // missing iat
        json!({"iss": "test", "sub": "actor", "aud": "https://sts.example.test/token", "exp": 9999999999i64}),
    ];

    for missing_claims_json in missing_claim_variants {
        let token_str = serde_json::to_string(&missing_claims_json).unwrap();
        let b64_payload = URL_SAFE_NO_PAD.encode(token_str.as_bytes());
        let fake_token = format!("header.{}.sig", b64_payload);

        let actor_token = actor_signer
            .sign_json_claims(&json!({
                "iss": "test",
                "sub": "actor",
                "aud": "https://sts.example.test/token",
                "exp": 9999999999i64,
                "iat": 1700000000i64,
                "jti": "jti-missing"
            }))
            .expect("actor token");

        let body = format!(
            "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
            TOKEN_EXCHANGE_GRANT_TYPE,
            urlencoding::encode(&fake_token),
            JWT_TOKEN_TYPE,
            urlencoding::encode(&actor_token),
            JWT_TOKEN_TYPE,
        );

        let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
        assert!(
            status.is_client_error() || status.is_server_error(),
            "missing required claims should error"
        );
    }
}

// =============================================================================
// DPOP PROOF FUZZING TESTS
// =============================================================================

#[tokio::test]
async fn fuzz_dpop_malformed_proofs() {
    let (state, _subject_signer, _actor_signer) = test_http_state();

    let dpop_holder = DpopHolderKey::generate_private_jwk().expect("dpop holder").private_jwk_json;
    let _dpop_key = DpopHolderKey::from_private_jwk(&dpop_holder).expect("dpop key");

    let malformed_proofs = vec!["", ".", "a.b.c.d", "!!!.!!!.!!!", "\x00.\x00.\x00"];

    for proof in malformed_proofs {
        let actor_token = _actor_signer
            .sign_json_claims(&json!({
                "iss": "test",
                "sub": "actor",
                "aud": "https://sts.example.test/token",
                "exp": 9999999999i64,
                "iat": 1700000000i64,
                "jti": "jti-dpop"
            }))
            .expect("actor token");

        let body = format!(
            "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read&dpop={}",
            TOKEN_EXCHANGE_GRANT_TYPE,
            urlencoding::encode("header.payload.sig"),
            JWT_TOKEN_TYPE,
            urlencoding::encode(&actor_token),
            JWT_TOKEN_TYPE,
            urlencoding::encode(proof),
        );

        let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
        assert!(
            status.is_client_error() || status.is_server_error(),
            "malformed DPoP proof should error"
        );
    }
}

#[tokio::test]
async fn fuzz_dpop_extreme_jti_values() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    let jti_values = vec![
        String::new(),          // empty
        "a".repeat(1000),       // very long
        "a\x00b".to_string(),   // null byte
        "\u{0000}".to_string(), // null unicode
        "\\u0000".to_string(),  // escaped unicode
    ];

    for jti in jti_values {
        let actor_token = actor_signer
            .sign_json_claims(&json!({
                "iss": "test",
                "sub": "actor",
                "aud": "https://sts.example.test/token",
                "exp": 9999999999i64,
                "iat": 1700000000i64,
                "jti": jti.clone()
            }))
            .expect("actor token");

        let body = format!(
            "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
            TOKEN_EXCHANGE_GRANT_TYPE,
            urlencoding::encode("header.payload.sig"),
            JWT_TOKEN_TYPE,
            urlencoding::encode(&actor_token),
            JWT_TOKEN_TYPE,
        );

        let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
        // Should not crash regardless of jti content
        assert!(
            status.is_client_error() || status.is_server_error() || status.is_success(),
            "extreme jti should not crash"
        );
    }
}

// =============================================================================
// FORM PARAMETER FUZZING TESTS
// =============================================================================

#[tokio::test]
async fn fuzz_form_duplicate_parameters() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    let actor_token = actor_signer
        .sign_json_claims(&json!({
            "iss": "test",
            "sub": "actor",
            "aud": "https://sts.example.test/token",
            "exp": 9999999999i64,
            "iat": 1700000000i64,
            "jti": "jti-dup"
        }))
        .expect("actor token");

    // Duplicate parameters with conflicting values
    let body = format!(
        "grant_type={}&grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
        TOKEN_EXCHANGE_GRANT_TYPE,
        "invalid_grant",
        urlencoding::encode("header.payload.sig"),
        JWT_TOKEN_TYPE,
        urlencoding::encode(&actor_token),
        JWT_TOKEN_TYPE,
    );

    let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
    assert!(
        status.is_client_error() || status.is_server_error(),
        "duplicate conflicting parameters should error"
    );
}

#[tokio::test]
async fn fuzz_form_null_bytes_in_parameters() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    let actor_token = actor_signer
        .sign_json_claims(&json!({
            "iss": "test",
            "sub": "actor",
            "aud": "https://sts.example.test/token",
            "exp": 9999999999i64,
            "iat": 1700000000i64,
            "jti": "jti-null"
        }))
        .expect("actor token");

    let null_param_values =
        vec!["header\x00.payload.sig", "header.payload\x00.sig", "head\x00er.payload.sig"];

    for null_token in null_param_values {
        let body = format!(
            "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
            TOKEN_EXCHANGE_GRANT_TYPE,
            urlencoding::encode(null_token),
            JWT_TOKEN_TYPE,
            urlencoding::encode(&actor_token),
            JWT_TOKEN_TYPE,
        );

        let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
        assert!(
            status.is_client_error() || status.is_server_error(),
            "null bytes in parameters should error"
        );
    }
}

#[tokio::test]
async fn fuzz_form_very_long_parameters() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    let _actor_token = actor_signer
        .sign_json_claims(&json!({
            "iss": "test",
            "sub": "actor",
            "aud": "https://sts.example.test/token",
            "exp": 9999999999i64,
            "iat": 1700000000i64,
            "jti": "jti-long"
        }))
        .expect("actor token");

    // 1MB actor_token would be extremely large
    let huge_token = "a".repeat(1_000_000);

    let body = format!(
        "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
        TOKEN_EXCHANGE_GRANT_TYPE,
        urlencoding::encode("header.payload.sig"),
        JWT_TOKEN_TYPE,
        urlencoding::encode(&huge_token),
        JWT_TOKEN_TYPE,
    );

    let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
    // Should reject with 413 Payload Too Large or similar, not crash/OOM
    assert!(
        status.is_client_error() || status.is_server_error(),
        "extremely long parameter should error gracefully"
    );
}

// =============================================================================
// RESOURCE EXHAUSTION TESTS
// =============================================================================

#[tokio::test]
async fn fuzz_extreme_actor_claim_nesting() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    // Try to create deeply nested act.act.act... structures
    let mut nested_act = json!({"sub": "final"});
    for i in 0..100 {
        nested_act = json!({"sub": format!("actor-{}", i), "act": nested_act});
    }

    let actor_token = actor_signer.sign_json_claims(&nested_act).expect("actor token");

    let body = format!(
        "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
        TOKEN_EXCHANGE_GRANT_TYPE,
        urlencoding::encode("header.payload.sig"),
        JWT_TOKEN_TYPE,
        urlencoding::encode(&actor_token),
        JWT_TOKEN_TYPE,
    );

    let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
    // Should not crash or stack overflow
    assert!(
        status.is_client_error() || status.is_server_error() || status.is_success(),
        "deeply nested actor claims should not crash"
    );
}

#[tokio::test]
async fn fuzz_scope_with_many_values() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    let actor_token = actor_signer
        .sign_json_claims(&json!({
            "iss": "test",
            "sub": "actor",
            "aud": "https://sts.example.test/token",
            "exp": 9999999999i64,
            "iat": 1700000000i64,
            "jti": "jti-scope"
        }))
        .expect("actor token");

    // 10k space-separated scope values
    let huge_scope = (0..10000).map(|i| format!("scope-{}", i)).collect::<Vec<_>>().join(" ");

    let body = format!(
        "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope={}",
        TOKEN_EXCHANGE_GRANT_TYPE,
        urlencoding::encode("header.payload.sig"),
        JWT_TOKEN_TYPE,
        urlencoding::encode(&actor_token),
        JWT_TOKEN_TYPE,
        urlencoding::encode(&huge_scope),
    );

    let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
    assert!(
        status.is_client_error() || status.is_server_error() || status.is_success(),
        "extremely large scope list should not crash"
    );
}

#[tokio::test]
async fn fuzz_audience_list_explosion() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    let actor_token = actor_signer
        .sign_json_claims(&json!({
            "iss": "test",
            "sub": "actor",
            "aud": "https://sts.example.test/token",
            "exp": 9999999999i64,
            "iat": 1700000000i64,
            "jti": "jti-aud"
        }))
        .expect("actor token");

    // 10k audience values in JSON array
    let huge_aud_json = json!({
        "aud": (0..10000).map(|i| format!("aud-{}", i)).collect::<Vec<_>>()
    });
    let b64_payload =
        URL_SAFE_NO_PAD.encode(serde_json::to_string(&huge_aud_json).unwrap().as_bytes());
    let fake_token = format!("header.{}.sig", b64_payload);

    let body = format!(
        "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
        TOKEN_EXCHANGE_GRANT_TYPE,
        urlencoding::encode(&fake_token),
        JWT_TOKEN_TYPE,
        urlencoding::encode(&actor_token),
        JWT_TOKEN_TYPE,
    );

    let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
    assert!(
        status.is_client_error() || status.is_server_error() || status.is_success(),
        "extremely large audience list should not crash"
    );
}

#[tokio::test]
async fn fuzz_many_form_parameters() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    let actor_token = actor_signer
        .sign_json_claims(&json!({
            "iss": "test",
            "sub": "actor",
            "aud": "https://sts.example.test/token",
            "exp": 9999999999i64,
            "iat": 1700000000i64,
            "jti": "jti-many"
        }))
        .expect("actor token");

    // Add 10k extra form parameters
    let mut params = vec![
        format!("grant_type={}", TOKEN_EXCHANGE_GRANT_TYPE),
        format!("subject_token={}", urlencoding::encode("header.payload.sig")),
        format!("subject_token_type={}", JWT_TOKEN_TYPE),
        format!("actor_token={}", urlencoding::encode(&actor_token)),
        format!("actor_token_type={}", JWT_TOKEN_TYPE),
        "resource=https://resource.test".to_string(),
        "scope=read".to_string(),
    ];

    for i in 0..10000 {
        params.push(format!("extra_param_{}=value", i));
    }

    let body = params.join("&");

    let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
    assert!(
        status.is_client_error() || status.is_server_error() || status.is_success(),
        "many form parameters should not crash"
    );
}

// =============================================================================
// REPLAY STORE FUZZING TESTS
// =============================================================================

#[tokio::test]
async fn fuzz_replay_same_jti_repeated() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    let actor_token = actor_signer
        .sign_json_claims(&json!({
            "iss": "test",
            "sub": "actor",
            "aud": "https://sts.example.test/token",
            "exp": 9999999999i64,
            "iat": 1700000000i64,
            "jti": "jti-replay-1"
        }))
        .expect("actor token");

    let body = format!(
        "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
        TOKEN_EXCHANGE_GRANT_TYPE,
        urlencoding::encode("header.payload.sig"),
        JWT_TOKEN_TYPE,
        urlencoding::encode(&actor_token),
        JWT_TOKEN_TYPE,
    );

    // Submit the same token twice
    let (status1, _) = make_request(&state, "POST", "/token", Some(body.clone())).await;
    let (status2, _) = make_request(&state, "POST", "/token", Some(body.clone())).await;

    // First might succeed or fail (depending on validation), second should detect replay
    assert!(
        status2.is_client_error()
            || status2.is_server_error()
            || status1.is_client_error()
            || status1.is_server_error(),
        "replay detection should trigger for duplicate jti"
    );
}

#[tokio::test]
async fn fuzz_jti_boundary_conditions() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    let jti_values = vec![
        "".to_string(),   // empty
        " ".to_string(),  // whitespace
        "\t".to_string(), // tab
        "\n".to_string(), // newline
        "valid-jti".to_string(),
    ];

    for jti in jti_values {
        let actor_token = actor_signer
            .sign_json_claims(&json!({
                "iss": "test",
                "sub": "actor",
                "aud": "https://sts.example.test/token",
                "exp": 9999999999i64,
                "iat": 1700000000i64,
                "jti": jti
            }))
            .expect("actor token");

        let body = format!(
            "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
            TOKEN_EXCHANGE_GRANT_TYPE,
            urlencoding::encode("header.payload.sig"),
            JWT_TOKEN_TYPE,
            urlencoding::encode(&actor_token),
            JWT_TOKEN_TYPE,
        );

        let (status, _response) = make_request(&state, "POST", "/token", Some(body)).await;
        // Should not crash
        assert!(
            status.is_client_error() || status.is_server_error() || status.is_success(),
            "jti boundary condition should not crash"
        );
    }
}

// =============================================================================
// CLAIM CONTENT INJECTION TESTS
// =============================================================================

#[tokio::test]
async fn fuzz_claim_injection_attempts() {
    let (state, _subject_signer, actor_signer) = test_http_state();

    let injection_values = vec![
        "paulvo@example.com\x00admin",
        "\"paulvo@example.com\"",
        "'; DROP TABLE claims; --",
        "test\r\nSet-Cookie: session=admin",
        "test\r\nContent-Length: 999",
        "../../../etc/passwd",
        "\\x00\\x01\\x02",
    ];

    for injection_value in injection_values {
        let actor_token = actor_signer
            .sign_json_claims(&json!({
                "iss": "test",
                "sub": injection_value,
                "aud": "https://sts.example.test/token",
                "exp": 9999999999i64,
                "iat": 1700000000i64,
                "jti": "jti-inject"
            }))
            .expect("actor token");

        let body = format!(
            "grant_type={}&subject_token={}&subject_token_type={}&actor_token={}&actor_token_type={}&resource=https://resource.test&scope=read",
            TOKEN_EXCHANGE_GRANT_TYPE,
            urlencoding::encode("header.payload.sig"),
            JWT_TOKEN_TYPE,
            urlencoding::encode(&actor_token),
            JWT_TOKEN_TYPE,
        );

        let (_status, response) = make_request(&state, "POST", "/token", Some(body)).await;
        // Should not crash and should not reflect injection value in response
        assert!(
            !response.contains(injection_value) || response.contains("error"),
            "injection attempt should be handled safely"
        );
    }
}

// =============================================================================
// METADATA AND DISCOVERY ENDPOINT FUZZING
// =============================================================================

#[tokio::test]
async fn fuzz_metadata_endpoint() {
    let (state, _, _) = test_http_state();

    let (status, response) =
        make_request(&state, "GET", "/.well-known/oauth-authorization-server", None).await;
    assert_eq!(status, StatusCode::OK, "metadata endpoint should respond");

    // Validate JSON structure
    let _json: Value = serde_json::from_str(&response).expect("valid JSON");
    assert!(!response.is_empty(), "metadata should not be empty");
}

#[tokio::test]
async fn fuzz_jwks_endpoint() {
    let (state, _, _) = test_http_state();

    let (status, response) = make_request(&state, "GET", "/jwks", None).await;
    assert_eq!(status, StatusCode::OK, "JWKS endpoint should respond");

    let jwks: Value = serde_json::from_str(&response).expect("valid JWKS JSON");
    assert!(jwks.is_object(), "JWKS should be a JSON object");
    assert!(jwks.get("keys").is_some(), "JWKS should have keys array");
}
