use super::*;
use reqwest::Client;
use serde::Serialize;
use std::collections::BTreeSet;
use sts_jose::{JoseSigner, RsaJoseSigner};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn signer() -> Result<RsaJoseSigner, Box<dyn std::error::Error>> {
    Ok(RsaJoseSigner::generate_for_tests("issuer-key")?)
}

fn subject_claims() -> sts_core::MintedClaims {
    sts_core::MintedClaims::new(
        "https://issuer.example/oauth2/default",
        "user@example.com",
        "api://obo",
        "obo.read",
        1_000,
        4_000_000_000,
        "jti-subject",
        "chat-mcp",
    )
}

#[derive(Debug, Clone, Serialize)]
struct AssertionWireClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    jti: String,
    sub_tok_hash: String,
}

#[derive(serde::Serialize)]
struct AssertionWireClaimsWithNbf {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    nbf: i64,
    iat: i64,
    jti: String,
    sub_tok_hash: String,
}

#[test]
fn validate_issuer_accepts_https_urls() -> TestResult {
    assert_eq!(validate_issuer("https://issuer.example/")?, "https://issuer.example/");
    Ok(())
}

#[test]
fn validate_issuer_accepts_loopback_http_urls() -> TestResult {
    for raw in ["http://localhost:8888/", "http://127.0.0.1:9000/", "http://[::1]:9000/"] {
        assert_eq!(validate_issuer(raw)?, raw);
    }
    Ok(())
}

#[test]
fn validate_issuer_rejects_unsafe_components() {
    for raw in
        ["https://issuer.example/?q=1", "https://issuer.example#fragment", "http://issuer.example/"]
    {
        let err = validate_issuer(raw).unwrap_err();
        assert_eq!(err.kind, VerifyErrorKind::InvalidIssuer);
    }
}

#[test]
fn build_anchor_ref_requires_a_jwks_source() {
    let err = build_anchor_ref(TrustAnchorKind::Idp, Some("https://issuer.example/"), None, None)
        .unwrap_err();
    assert_eq!(err.kind, VerifyErrorKind::InvalidAnchor);
}

#[test]
fn build_anchor_ref_accepts_https_jwks_url() -> TestResult {
    let anchor = build_anchor_ref(
        TrustAnchorKind::Idp,
        Some("https://issuer.example/"),
        Some("https://issuer.example/jwks"),
        None,
    )?;
    assert_eq!(anchor.kind, TrustAnchorKind::Idp);
    assert_eq!(anchor.jwks_url.as_deref(), Some("https://issuer.example/jwks"));
    Ok(())
}

#[test]
fn build_verification_plan_rejects_collapsed_actor_and_client_anchors() -> TestResult {
    let idp = build_anchor_ref(
        TrustAnchorKind::Idp,
        Some("https://issuer.example/"),
        Some("https://issuer.example/jwks"),
        None,
    )?;
    let actor = build_anchor_ref(
        TrustAnchorKind::Actor,
        None,
        Some("https://anchor.example/actor.jwks"),
        None,
    )?;
    let client = build_anchor_ref(
        TrustAnchorKind::Client,
        None,
        Some("https://anchor.example/actor.jwks"),
        None,
    )?;

    let err = build_verification_plan(idp, actor, client).unwrap_err();
    assert_eq!(err.kind, VerifyErrorKind::AnchorCollision);
    Ok(())
}

#[test]
fn key_binding_uses_longest_registered_identity_prefix() {
    let registry =
        BTreeSet::from(["svc".to_string(), "svc-staging".to_string(), "chat-mcp".to_string()]);
    assert!(kid_belongs_to_claimed_identity("svc-key-1", "svc", &registry));
    assert!(kid_belongs_to_claimed_identity("svc-staging-key-1", "svc-staging", &registry));
    assert!(!kid_belongs_to_claimed_identity("svc-staging-key-1", "svc", &registry));
    assert!(!kid_belongs_to_claimed_identity("other-client-key-1", "chat-mcp", &registry));
}

#[tokio::test]
async fn discovery_fetches_jwks_uri_from_local_server() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let issuer = format!("http://{}/auth/v1/", listener.local_addr()?);
    let advertised = issuer.clone();
    let app = axum::Router::new().route(
        "/auth/v1/.well-known/openid-configuration",
        axum::routing::get(move || async move {
            axum::Json(DiscoveryDocument {
                issuer: advertised,
                jwks_uri: "https://issuer.example/oauth2/default/jwks".to_string(),
            })
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = Client::new();
    let doc = discover_document(&client, &issuer).await?;
    assert_eq!(doc.jwks_uri, "https://issuer.example/oauth2/default/jwks");
    let err = discover_document(&client, issuer.trim_end_matches('/')).await.unwrap_err();
    assert_eq!(err.kind, VerifyErrorKind::DiscoveryFailed);
    Ok(())
}

#[test]
fn subject_issuer_must_match_exactly_in_both_directions() -> TestResult {
    let signer = signer()?;
    let keys = signer.public_jwks();
    let issuers = ["https://issuer.example/auth/v1", "https://issuer.example/auth/v1/"];
    for issued in issuers {
        let mut claims = subject_claims();
        claims.iss = issued.to_string();
        let token = signer.sign_claims(&claims)?;
        for expected in issuers {
            let result = verify_subject_token(
                &token,
                &keys,
                expected,
                &["api://obo".into()],
                &["RS256".into()],
                30,
            );
            if expected == issued {
                assert_eq!(result?.iss, issued);
            } else {
                assert_eq!(result.unwrap_err().kind, VerifyErrorKind::InvalidIssuer);
            }
        }
    }
    Ok(())
}

#[test]
fn subject_token_verification_round_trips_against_jwks() -> TestResult {
    let signer = signer()?;
    let token = signer.sign_claims(&subject_claims())?;
    let claims = verify_subject_token(
        &token,
        &signer.public_jwks(),
        "https://issuer.example/oauth2/default",
        &[String::from("api://obo")],
        &[String::from("RS256")],
        30,
    )?;
    assert_eq!(claims.iss, "https://issuer.example/oauth2/default");
    assert_eq!(claims.sub.as_deref(), Some("user@example.com"));
    Ok(())
}

#[test]
fn subject_token_verification_rejects_unconfigured_alg() -> TestResult {
    let signer = signer()?;
    let token = signer.sign_claims(&subject_claims())?;
    let err = verify_subject_token(
        &token,
        &signer.public_jwks(),
        "https://issuer.example/oauth2/default",
        &[String::from("api://obo")],
        &[String::from("ML-DSA-65")],
        30,
    )
    .unwrap_err();
    assert_eq!(err.kind, VerifyErrorKind::InvalidToken);
    Ok(())
}

#[test]
fn assertion_verification_requires_subject_binding() -> TestResult {
    let signer = signer()?;
    let issued_at = now_unix();
    let token = signer.sign_json_claims(&AssertionWireClaims {
        iss: "chat-mcp".to_string(),
        sub: "chat-mcp".to_string(),
        aud: "https://sts.example/".to_string(),
        exp: issued_at + 600,
        iat: issued_at,
        jti: "jti-1".to_string(),
        sub_tok_hash: subject_token_hash("subject-token"),
    })?;
    let claims = verify_assertion(
        &token,
        &signer.public_jwks(),
        AssertionVerificationOptions {
            expected_issuer: "https://sts.example/",
            expected_audiences: &[
                "https://sts.example/".to_string(),
                "https://sts.example/token".to_string(),
            ],
            clock_skew_leeway: 30,
            max_ttl: 3600,
            binding_subject_token: Some("subject-token"),
            require_subject_binding: true,
            key_binding_registry: None,
            issuer_policy: AssertionIssuerPolicy::SelfIssued,
        },
    )?;
    assert_eq!(claims.sub, "chat-mcp");
    assert!(claims.sub_tok_hash.is_some());
    Ok(())
}

#[test]
fn rfc7523_assertion_audience_is_always_validated() -> TestResult {
    let signer = signer()?;
    let issued_at = now_unix();
    let token = signer.sign_json_claims(&AssertionWireClaims {
        iss: "https://sts.example".to_string(),
        sub: "https://sts.example".to_string(),
        aud: "https://attacker.example/token".to_string(),
        exp: issued_at + 600,
        iat: issued_at,
        jti: "jti-audience-bypass".to_string(),
        sub_tok_hash: subject_token_hash("subject-token"),
    })?;

    let err = match verify_assertion(
        &token,
        &signer.public_jwks(),
        AssertionVerificationOptions {
            expected_issuer: "https://sts.example/",
            expected_audiences: &[
                "https://sts.example".to_string(),
                "https://sts.example/token".to_string(),
            ],
            clock_skew_leeway: 30,
            max_ttl: 3600,
            binding_subject_token: Some("subject-token"),
            require_subject_binding: true,
            key_binding_registry: None,
            issuer_policy: AssertionIssuerPolicy::SelfIssued,
        },
    ) {
        Ok(_) => return Err("assertion with wrong audience was accepted".into()),
        Err(err) => err,
    };
    assert_eq!(err.kind, VerifyErrorKind::InvalidAudience);
    Ok(())
}

// Regression test for #150: per RFC 7523 §3 item 1 the assertion `iss` must
// only be PRESENT/unique (compared by Simple String Comparison) — it is NOT
// required to equal the AS's configured issuer, and §5 places issuer-trust
// out of scope. For a self-issued client/actor assertion `iss == sub ==
// client_id`, which is NOT the AS issuer. This test pins that a valid such
// assertion verifies even though `claims.iss != options.expected_issuer`, so a
// future "wire in expected_issuer" change that broke every client cannot land
// silently. Trust is bound by iss==sub + audience + (in prod) the key-binding
// registry and the client/actor allowlist — not by issuer equality.
#[test]
fn rfc7523_assertion_iss_need_not_equal_configured_issuer() -> TestResult {
    let signer = signer()?;
    let issued_at = now_unix();
    let token = signer.sign_json_claims(&AssertionWireClaims {
        iss: "chat-mcp".to_string(),
        sub: "chat-mcp".to_string(),
        aud: "https://sts.example/token".to_string(),
        exp: issued_at + 600,
        iat: issued_at,
        jti: "jti-iss-not-as".to_string(),
        sub_tok_hash: subject_token_hash("subject-token"),
    })?;
    let claims = verify_assertion(
        &token,
        &signer.public_jwks(),
        AssertionVerificationOptions {
            // Deliberately a DIFFERENT value from claims.iss ("chat-mcp").
            expected_issuer: "https://sts.example/",
            expected_audiences: &[
                "https://sts.example/".to_string(),
                "https://sts.example/token".to_string(),
            ],
            clock_skew_leeway: 30,
            max_ttl: 3600,
            binding_subject_token: Some("subject-token"),
            require_subject_binding: true,
            key_binding_registry: None,
            issuer_policy: AssertionIssuerPolicy::SelfIssued,
        },
    )?;
    assert_eq!(claims.iss, "chat-mcp");
    assert_ne!(claims.iss, "https://sts.example/");
    Ok(())
}

// Regression test for #136: an assertion with iat = i64::MIN must NOT bypass
// the max_ttl cap. With plain subtraction `exp - iat` wrapped negative → the
// cap check passed (release) / panicked (debug). saturating_sub makes the
// span saturate to i64::MAX, so it exceeds the cap and is rejected.
#[test]
fn assertion_lifetime_rejects_iat_underflow_overflow_attack() {
    let claims = AssertionClaims {
        iss: "evil".to_string(),
        sub: "evil".to_string(),
        aud: serde_json::Value::String("https://sts.example/token".to_string()),
        exp: 4_000_000_000, // a normal, non-expired future exp
        nbf: None,
        iat: Some(i64::MIN), // the attack: makes exp - iat wrap without saturation
        jti: Some("jti-overflow".to_string()),
        sub_tok_hash: None,
    };
    let result = validate_assertion_lifetime(&claims, 3600, 30);
    assert!(
        result.is_err(),
        "iat=i64::MIN must be rejected (max_ttl cap must not be bypassed by overflow)"
    );
    assert_eq!(result.unwrap_err().kind, VerifyErrorKind::InvalidLifetime);
}

// Regression test for #175: a client/actor assertion carrying a future `nbf`
// must be rejected. RFC 7523 §3 item 5 (rfc7523.txt:331-333): the JWT MAY carry
// an `nbf`, but once present it identifies "the time before which the token MUST
// NOT be accepted for processing". Subject tokens already honor `nbf`
// (verify_subject_token passes claims.nbf); assertions previously dropped it
// (AssertionClaims had no nbf field; the verify path passed None). This drives
// the real verify_assertion path end to end.
#[test]
fn rfc7523_assertion_with_future_nbf_is_rejected() -> TestResult {
    let signer = signer()?;
    let issued_at = now_unix();
    let token = signer.sign_json_claims(&AssertionWireClaimsWithNbf {
        iss: "chat-mcp".to_string(),
        sub: "chat-mcp".to_string(),
        aud: "https://sts.example/token".to_string(),
        exp: issued_at + 600,
        // not valid for another hour — well beyond clock_skew_leeway (30s)
        nbf: issued_at + 3600,
        iat: issued_at,
        jti: "jti-future-nbf".to_string(),
        sub_tok_hash: subject_token_hash("subject-token"),
    })?;
    let result = verify_assertion(
        &token,
        &signer.public_jwks(),
        AssertionVerificationOptions {
            expected_issuer: "https://sts.example/",
            expected_audiences: &["https://sts.example/token".to_string()],
            clock_skew_leeway: 30,
            max_ttl: 7200,
            binding_subject_token: Some("subject-token"),
            require_subject_binding: true,
            key_binding_registry: None,
            issuer_policy: AssertionIssuerPolicy::SelfIssued,
        },
    );
    let err = result.expect_err("assertion with a future nbf must not be accepted");
    assert_eq!(err.kind, VerifyErrorKind::InvalidLifetime);
    Ok(())
}

// Regression guard for #175: a past `nbf` (already valid) must still pass, so the
// fix only rejects not-yet-valid assertions and does not break normal ones.
#[test]
fn rfc7523_assertion_with_past_nbf_is_accepted() -> TestResult {
    let signer = signer()?;
    let issued_at = now_unix();
    let token = signer.sign_json_claims(&AssertionWireClaimsWithNbf {
        iss: "chat-mcp".to_string(),
        sub: "chat-mcp".to_string(),
        aud: "https://sts.example/token".to_string(),
        exp: issued_at + 600,
        nbf: issued_at - 60, // already valid
        iat: issued_at,
        jti: "jti-past-nbf".to_string(),
        sub_tok_hash: subject_token_hash("subject-token"),
    })?;
    verify_assertion(
        &token,
        &signer.public_jwks(),
        AssertionVerificationOptions {
            expected_issuer: "https://sts.example/",
            expected_audiences: &["https://sts.example/token".to_string()],
            clock_skew_leeway: 30,
            max_ttl: 7200,
            binding_subject_token: Some("subject-token"),
            require_subject_binding: true,
            key_binding_registry: None,
            issuer_policy: AssertionIssuerPolicy::SelfIssued,
        },
    )?;
    Ok(())
}

// Regression test for #136: validate_time_window must not wrap on an extreme exp.
#[test]
fn time_window_rejects_overflow_exp() {
    // exp = i64::MAX: saturating_add(leeway) must not wrap; token is genuinely
    // "future" so it is NOT expired — but the point is it must not PANIC or wrap.
    assert!(validate_time_window(i64::MAX, None, 30).is_ok());
    // exp = i64::MIN: clearly expired, must be rejected without underflow panic.
    assert!(validate_time_window(i64::MIN, None, 30).is_err());
}
