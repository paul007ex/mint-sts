use super::*;
use aws_lc_rs::{
    encoding::{AsDer, Pkcs8V1Der},
    signature::RsaKeyPair,
};
use axum::body::Body;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::header::{CONTENT_TYPE, HeaderName};
use http::{Method, Request};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePrivateKey;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use sts_config::{
    ConfigSource, ImpersonationPolicyEntry, ImpersonationSelector, TokenExchangeMode,
    TrustedActorIssuer,
};
use sts_core::ACCESS_TOKEN_TYPE;
use sts_jose::RsaJoseSigner;
use sts_replay::{ReplayStore, RevocationStore};
use tower::ServiceExt;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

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
struct AssertionWireClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    jti: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_tok_hash: Option<String>,
}

fn signer(_seed: u64, kid: &str) -> TestResult<RsaJoseSigner> {
    Ok(RsaJoseSigner::generate_for_tests(kid)?)
}

fn private_key_pem(_seed: u64) -> TestResult<String> {
    let key_pair = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)?;
    let der = AsDer::<Pkcs8V1Der>::as_der(&key_pair)?;
    pkcs8_pem(der.as_ref())
}

fn pkcs8_pem(der: &[u8]) -> TestResult<String> {
    let encoded = STANDARD.encode(der);
    let mut body = String::new();
    for chunk in encoded.as_bytes().chunks(64) {
        body.push_str(std::str::from_utf8(chunk)?);
        body.push('\n');
    }
    Ok(format!("-----BEGIN PRIVATE KEY-----\n{body}-----END PRIVATE KEY-----\n"))
}

fn invalid_private_jwk_json(kid: &str) -> String {
    serde_json::json!({
        "kty": "RSA",
        "kid": kid,
        "n": URL_SAFE_NO_PAD.encode(vec![0xff; 256]),
        "e": URL_SAFE_NO_PAD.encode([0x01, 0x00, 0x01]),
        "d": URL_SAFE_NO_PAD.encode(vec![0x7f; 256]),
    })
    .to_string()
}

#[cfg(feature = "pqc-openssl-unstable")]
fn mldsa_private_jwk(seed: [u8; 32], kid: &str) -> TestResult<String> {
    let signer = sts_jose::MlDsaJoseSigner::from_seed_for_tests(
        sts_jose::MlDsaAlgorithm::MlDsa65,
        seed,
        kid,
    )
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let public = signer.public_jwks().keys[0]
        .pub_
        .clone()
        .ok_or_else(|| std::io::Error::other("public key missing"))?;
    Ok(serde_json::json!({
        "kty": "AKP",
        "kid": kid,
        "use": "sig",
        "alg": "ML-DSA-65",
        "pub": public,
        "priv": URL_SAFE_NO_PAD.encode(seed),
    })
    .to_string())
}

fn temp_bootstrap_dir(name: &str) -> TestResult<PathBuf> {
    let unique = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let path = std::env::temp_dir().join(format!("sts-rs-{name}-{}-{unique}", std::process::id()));
    fs::create_dir_all(&path)?;
    Ok(path)
}

fn write_file(path: &Path, contents: &str) -> TestResult {
    fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

struct BootstrapFixture {
    source: ConfigSource,
    #[cfg(feature = "pqc-openssl-unstable")]
    subject_signer: RsaJoseSigner,
    #[cfg(feature = "pqc-openssl-unstable")]
    actor_signer: RsaJoseSigner,
}

fn bootstrap_fixture(dir: &Path) -> TestResult<BootstrapFixture> {
    let sts_key_file = dir.join("sts-private.pem");
    let sts_secrets_dir = dir.join("sts-secrets");
    write_file(&sts_key_file, &private_key_pem(10)?)?;
    fs::create_dir_all(&sts_secrets_dir)?;

    let subject_signer = signer(11, "subject-key-1")?;
    let actor_signer = signer(12, "chat-mcp-key-1")?;
    let idp_jwks_file = dir.join("idp-jwks.json");
    let actor_jwks_file = dir.join("actor-jwks.json");
    write_file(&idp_jwks_file, &serde_json::to_string(&subject_signer.public_jwks())?)?;
    write_file(&actor_jwks_file, &serde_json::to_string(&actor_signer.public_jwks())?)?;

    let source = ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default".to_string()),
        ("EXPECTED_SUBJECT_AUD", "api://obo".to_string()),
        ("ACTOR_IDS", "chat-mcp".to_string()),
        ("CLIENT_IDS", "chat-mcp".to_string()),
        ("OBO_STS_ISSUER", "http://localhost:8888".to_string()),
        ("OBO_STS_KEY_FILE", sts_key_file.display().to_string()),
        ("GATEWAY_ACTOR_ID", "chat-mcp".to_string()),
        ("STS_SIGNING_PROVIDER", "file".to_string()),
        ("STS_SIGNING_KID", "mint-sts-key-1".to_string()),
        ("STS_SIGNING_ALG", "RS256".to_string()),
        ("STS_TOKEN_EXCHANGE_MODE", "both".to_string()),
        ("CLIENT_AUTH_POLICY", "auto".to_string()),
        ("STS_PQC_PREFERRED", "false".to_string()),
        ("STS_ALLOW_NON_PQC", "true".to_string()),
        ("STS_INBOUND_PQC_PREFERRED", "false".to_string()),
        ("STS_ALLOW_NON_PQC_INBOUND", "true".to_string()),
        ("STS_INBOUND_ASSERTION_ALGS", "RS256".to_string()),
        ("STS_SUBJECT_TOKEN_SIGNING_ALGS", "RS256".to_string()),
        ("STS_REPLAY_BACKEND", "memory".to_string()),
        ("STS_REVOCATION_BACKEND", "memory".to_string()),
        ("STS_SECRETS_DIR", sts_secrets_dir.to_string_lossy().to_string()),
        ("IDP_JWKS_FILE", idp_jwks_file.display().to_string()),
        ("ACTOR_JWKS_FILE", actor_jwks_file.display().to_string()),
        ("CLIENT_JWKS_FILE", actor_jwks_file.display().to_string()),
        ("STS_HTTP_ADDR", "127.0.0.1:8080".to_string()),
        ("LOG_LEVEL", "info".to_string()),
        (
            "TARGET_POLICY_JSON",
            r#"{"api://chat-mcp":{"allowed_scopes":["chat.read"],"default_scopes":["chat.read"]}}"#
                .to_string(),
        ),
    ]);
    Ok(BootstrapFixture {
        source,
        #[cfg(feature = "pqc-openssl-unstable")]
        subject_signer,
        #[cfg(feature = "pqc-openssl-unstable")]
        actor_signer,
    })
}

fn bootstrap_source(dir: &Path) -> TestResult<ConfigSource> {
    Ok(bootstrap_fixture(dir)?.source)
}

fn bootstrap_pairs_without_signing_key(base: &ConfigSource) -> TestResult<Vec<(String, String)>> {
    [
        "IDP_ISSUER",
        "EXPECTED_SUBJECT_AUD",
        "ACTOR_IDS",
        "CLIENT_IDS",
        "GATEWAY_ACTOR_ID",
        "OBO_STS_ISSUER",
        "OBO_STS_KEY_FILE",
        "STS_SIGNING_PROVIDER",
        "STS_SIGNING_KID",
        "STS_TOKEN_EXCHANGE_MODE",
        "CLIENT_AUTH_POLICY",
        "IDP_JWKS_FILE",
        "ACTOR_JWKS_FILE",
        "CLIENT_JWKS_FILE",
        "STS_SECRETS_DIR",
        "STS_HTTP_ADDR",
        "STS_REPLAY_BACKEND",
        "STS_REVOCATION_BACKEND",
        "LOG_LEVEL",
        "TARGET_POLICY_JSON",
        "STS_SIGNING_ALG",
        "STS_PQC_PREFERRED",
        "STS_ALLOW_NON_PQC",
        "STS_INBOUND_PQC_PREFERRED",
        "STS_ALLOW_NON_PQC_INBOUND",
        "STS_INBOUND_ASSERTION_ALGS",
        "STS_SUBJECT_TOKEN_SIGNING_ALGS",
    ]
    .into_iter()
    .map(|key| {
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>((
            key.to_string(),
            base.get(key).ok_or_else(|| std::io::Error::other("source key missing"))?.to_string(),
        ))
    })
    .collect()
}

#[tokio::test]
async fn bootstrap_builds_complete_state_from_safe_files() -> TestResult {
    let dir = temp_bootstrap_dir("accepted")?;
    let source = bootstrap_source(&dir)?;
    let state = build_state_from_source(&source).await?;
    assert_eq!(state.published_jwks.keys.len(), 1);
    assert_eq!(state.subject_jwks.keys.len(), 1);
    assert_eq!(state.actor_jwks.keys.len(), 1);
    assert_eq!(state.client_jwks.keys.len(), 1);
    Ok(())
}

#[tokio::test]
async fn mixed_idp_jwks_preserves_only_the_permitted_signer() -> TestResult {
    let dir = temp_bootstrap_dir("mixed-issuer")?;
    let source = bootstrap_source(&dir)?;
    let allowed = signer(11, "subject")?;
    let other_pem = private_key_pem(12)?;
    let other = RsaJoseSigner::from_pkcs1_pem(&other_pem, "other")?;
    let mut keys = other.public_jwks();
    keys.keys[0].alg = "RS384".into();
    keys.keys.extend(allowed.public_jwks().keys);
    let path = dir.join("idp-jwks.json");
    write_file(&path, &serde_json::to_string(&keys)?)?;
    let state = build_state_from_source(&source).await?;
    assert_eq!(state.subject_jwks, allowed.public_jwks());
    let verify = |token: &str| {
        verify_subject_token(
            token,
            &state.subject_jwks,
            &state.config.idp_issuer,
            &["api://obo".to_string()],
            &state.config.subject_token_signing_algs,
            30,
        )
    };
    let now = unix_now();
    let claims = verify(&signed_subject_token(&allowed, now)?)?;
    let mut header = Header::new(Algorithm::RS384);
    header.kid = Some("other".into());
    let token = encode(&header, &claims, &EncodingKey::from_rsa_pem(other_pem.as_bytes())?)?;
    assert!(verify(&token).is_err());
    // The actor/client file loader must still reject unsupported signing keys.
    assert!(load_public_jwks_file(&path, "actor JWKS", false, None).is_err());
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn mixed_idp_jwks_reselects_verification_keys_on_reload() -> TestResult {
    let dir = temp_bootstrap_dir("reload-issuer")?;
    let source = bootstrap_source(&dir)?;
    let path = dir.join("idp-jwks.json");
    let old = signer(11, "old")?;
    let new = signer(12, "new")?;
    let mut retired = serde_json::to_value(&old.public_jwks().keys[0])?;
    let mut active = serde_json::to_value(&new.public_jwks().keys[0])?;
    active["key_ops"] = serde_json::json!(["verify"]);
    let encryption = serde_json::json!({"use": "enc", "kty": "RSA", "alg": "RS256"});
    let write_keys = |old_key: &Value| {
        let doc = serde_json::json!({"keys": [encryption, old_key, active]});
        write_file(&path, &doc.to_string())
    };
    write_keys(&retired)?;
    let overlap = build_state_from_source(&source).await?;
    assert_eq!(overlap.subject_jwks.keys.len(), 2);
    retired["key_ops"] = serde_json::json!(["sign"]);
    write_keys(&retired)?;
    let reloaded = build_state_from_source(&source).await?;
    assert_eq!(reloaded.subject_jwks, new.public_jwks());
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[tokio::test]
async fn mixed_idp_jwks_selects_the_configured_ml_dsa_algorithm() -> TestResult {
    use sts_jose::{MlDsaAlgorithm, MlDsaJoseSigner};

    let dir = temp_bootstrap_dir("mixed-pqc")?;
    let mut config = RuntimeConfig::from_source(&bootstrap_source(&dir)?)?;
    let mut keys = signer(11, "rsa")?.public_jwks();
    let signers = [
        MlDsaJoseSigner::from_seed_for_tests(MlDsaAlgorithm::MlDsa44, [44; 32], "pq44")?,
        MlDsaJoseSigner::from_seed_for_tests(MlDsaAlgorithm::MlDsa65, [65; 32], "pq65")?,
    ];
    for signer in &signers {
        keys.keys.extend(signer.public_jwks().keys);
    }
    write_file(&dir.join("idp-jwks.json"), &serde_json::to_string(&keys)?)?;
    for signer in signers {
        config.subject_token_signing_algs = vec![signer.alg().into()];
        let state = build_state_from_config(config.clone()).await?;
        assert_eq!(state.subject_jwks, signer.public_jwks());
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[tokio::test]
async fn mixed_idp_jwks_rejects_ambiguous_empty_and_invalid_sets() -> TestResult {
    let dir = temp_bootstrap_dir("invalid-issuer")?;
    let config = RuntimeConfig::from_source(&bootstrap_source(&dir)?)?;
    let path = dir.join("idp-jwks.json");
    let key = serde_json::to_value(&signer(11, "subject")?.public_jwks().keys[0])?;
    let mut other = key.clone();
    other["alg"] = "RS384".into();
    other["kid"] = "other".into();
    let mut private = other.clone();
    private["d"] = "must-be-rejected".into();
    let mut blank = key.clone();
    blank["kid"] = " ".into();
    let invalid = serde_json::json!({"kid": "broken", "kty": "RSA", "alg": "RS256"});
    for keys in [
        vec![other],
        vec![key.clone(), blank],
        vec![key.clone(), key.clone()],
        vec![key.clone(), private],
        vec![key, invalid],
    ] {
        write_file(&path, &serde_json::json!({"keys": keys}).to_string())?;
        assert!(build_state_from_config(config.clone()).await.is_err());
    }
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[cfg(not(feature = "redis-state"))]
#[tokio::test]
async fn bootstrap_rejects_redis_backend_when_feature_is_absent() -> TestResult {
    let dir = temp_bootstrap_dir("redis-feature-absent")?;
    let mut pairs = bootstrap_pairs_without_signing_key(&bootstrap_source(&dir)?)?;
    pairs.push(("STS_REPLAY_BACKEND".to_string(), "redis".to_string()));
    pairs.push(("STS_REDIS_URL".to_string(), "rediss://redis.example.invalid:6380/0".to_string()));
    pairs.push(("STS_REDIS_REQUIRE_TLS".to_string(), "true".to_string()));
    pairs.push(("STS_REDIS_KEY_PREFIX".to_string(), "mint-test".to_string()));
    pairs.push(("STS_REDIS_TIMEOUT_MS".to_string(), "500".to_string()));
    let source = ConfigSource::from_pairs(pairs);
    let err = build_state_from_source(&source)
        .await
        .err()
        .ok_or_else(|| std::io::Error::other("redis backend should require redis-state feature"))?;
    let rendered = err.to_string();
    assert!(rendered.contains("redis-state feature"));
    assert!(rendered.contains("STS_REPLAY_BACKEND"));
    Ok(())
}

#[tokio::test]
async fn bootstrap_rejects_missing_signing_key_before_serving() -> TestResult {
    let dir = temp_bootstrap_dir("missing-key")?;
    let source = bootstrap_source(&dir)?;
    fs::remove_file(dir.join("sts-private.pem"))?;
    let err = build_state_from_source(&source)
        .await
        .err()
        .ok_or_else(|| std::io::Error::other("missing key should fail bootstrap"))?;
    assert!(matches!(err, BootstrapError::Io { .. }));
    Ok(())
}

#[tokio::test]
async fn bootstrap_rejects_private_material_in_public_jwks() -> TestResult {
    let dir = temp_bootstrap_dir("private-jwks")?;
    let source = bootstrap_source(&dir)?;
    write_file(
        &dir.join("actor-jwks.json"),
        &format!(r#"{{"keys":[{}]}}"#, invalid_private_jwk_json("chat-mcp-key-1")),
    )?;
    let err = build_state_from_source(&source)
        .await
        .err()
        .ok_or_else(|| std::io::Error::other("private public JWKS should fail bootstrap"))?;
    assert!(matches!(err, BootstrapError::InvalidJwks { .. }));
    assert!(err.to_string().contains("private JWK member"));
    Ok(())
}

// #156: ACTOR_JWKS_SHA256 / CLIENT_JWKS_SHA256 pins were parsed but never
// enforced — a fail-open integrity control. These tests pin the contract:
// matching pin loads, wrong pin fails closed, absent pin is a no-op.
#[test]
fn jwks_pin_matching_sha256_loads() -> TestResult {
    let dir = temp_bootstrap_dir("jwks-pin-ok")?;
    let path = dir.join("actor-jwks.json");
    let generated = RsaJoseSigner::generate_private_jwk()?;
    let body =
        serde_json::to_string(&sts_jose::JwksDocument::new(vec![generated.public_jwk.clone()]))?;
    write_file(&path, &body)?;
    let pin = hex_lower(&Sha256::digest(body.as_bytes()));
    let doc = load_public_jwks_file(&path, "actor JWKS", false, Some(&pin))?;
    assert_eq!(doc.keys.len(), 1);
    Ok(())
}

#[test]
fn jwks_pin_mismatch_fails_closed() -> TestResult {
    let dir = temp_bootstrap_dir("jwks-pin-bad")?;
    let path = dir.join("actor-jwks.json");
    let generated = RsaJoseSigner::generate_private_jwk()?;
    let body =
        serde_json::to_string(&sts_jose::JwksDocument::new(vec![generated.public_jwk.clone()]))?;
    write_file(&path, &body)?;
    // A valid-shape but wrong digest: tampered file must be rejected.
    let wrong = "0".repeat(64);
    let err = load_public_jwks_file(&path, "actor JWKS", false, Some(&wrong)).unwrap_err();
    assert!(matches!(err, BootstrapError::InvalidJwks { .. }));
    assert!(err.to_string().contains("integrity pin mismatch"));
    Ok(())
}

#[test]
fn jwks_pin_is_case_insensitive_and_trimmed() -> TestResult {
    let dir = temp_bootstrap_dir("jwks-pin-case")?;
    let path = dir.join("actor-jwks.json");
    let generated = RsaJoseSigner::generate_private_jwk()?;
    let body =
        serde_json::to_string(&sts_jose::JwksDocument::new(vec![generated.public_jwk.clone()]))?;
    write_file(&path, &body)?;
    let pin = format!("  {}  ", hex_lower(&Sha256::digest(body.as_bytes())).to_uppercase());
    load_public_jwks_file(&path, "actor JWKS", false, Some(&pin))?;
    Ok(())
}

#[tokio::test]
async fn bootstrap_rejects_unknown_signing_provider() -> TestResult {
    for provider in ["aws-kms", "gcp-kms", "pkcs11", "invalid-provider"] {
        let dir = temp_bootstrap_dir(&format!("unknown-signing-provider-{provider}"))?;
        let base = bootstrap_source(&dir)?;
        let mut pairs = bootstrap_pairs_without_signing_key(&base)?;
        pairs.push((
            "OBO_STS_KEY_FILE".to_string(),
            dir.join("sts-private.pem").display().to_string(),
        ));
        pairs.push(("STS_SIGNING_PROVIDER".to_string(), provider.to_string()));
        let err = build_state_from_source(&ConfigSource::from_pairs(pairs))
            .await
            .err()
            .ok_or_else(|| std::io::Error::other("unsupported provider must fail closed"))?;
        assert!(matches!(err, BootstrapError::Jose(_)), "{provider}");
        assert!(err.to_string().contains("unsupported STS signing provider"), "{provider}");
    }
    Ok(())
}

#[cfg(not(feature = "pqc-openssl-unstable"))]
#[tokio::test]
async fn bootstrap_rejects_default_pqc_inbound_when_backend_unavailable() -> TestResult {
    let dir = temp_bootstrap_dir("default-pqc")?;
    let base = bootstrap_source(&dir)?;
    let mut pairs = bootstrap_pairs_without_signing_key(&base)?;
    pairs.retain(|(key, _)| {
        !matches!(
            key.as_str(),
            "STS_INBOUND_PQC_PREFERRED"
                | "STS_ALLOW_NON_PQC_INBOUND"
                | "STS_INBOUND_ASSERTION_ALGS"
                | "STS_SUBJECT_TOKEN_SIGNING_ALGS"
        )
    });
    pairs.extend([
        ("STS_INBOUND_PQC_PREFERRED".to_string(), "true".to_string()),
        ("STS_ALLOW_NON_PQC_INBOUND".to_string(), "false".to_string()),
        ("STS_INBOUND_ASSERTION_ALGS".to_string(), "ML-DSA-65".to_string()),
        ("STS_SUBJECT_TOKEN_SIGNING_ALGS".to_string(), "ML-DSA-65".to_string()),
    ]);
    let source = ConfigSource::from_pairs(pairs);
    let err = build_state_from_source(&source)
        .await
        .err()
        .ok_or_else(|| std::io::Error::other("writable key should fail bootstrap"))?;
    assert!(matches!(err, BootstrapError::Jose(_)));
    assert!(err.to_string().contains("PQC inbound assertion verification backend"));
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[tokio::test]
async fn bootstrap_defaults_to_mldsa_signer() -> TestResult {
    let dir = temp_bootstrap_dir("mldsa-key")?;
    let fixture = bootstrap_fixture(&dir)?;
    let mldsa_key_file = dir.join("sts-mldsa-private.json");
    write_file(&mldsa_key_file, &mldsa_private_jwk([44_u8; 32], "sts-mldsa-kid")?)?;
    let inbound_assertion_signer = sts_jose::MlDsaJoseSigner::from_seed_for_tests(
        sts_jose::MlDsaAlgorithm::MlDsa65,
        [45_u8; 32],
        "chat-mcp-mldsa-assertion-key-1",
    )
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let wrong_assertion_signer = sts_jose::MlDsaJoseSigner::from_seed_for_tests(
        sts_jose::MlDsaAlgorithm::MlDsa65,
        [46_u8; 32],
        "chat-mcp-mldsa-assertion-key-1",
    )
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let inbound_assertion_jwks_file = dir.join("inbound-mldsa-jwks.json");
    write_file(
        &inbound_assertion_jwks_file,
        &serde_json::to_string(&inbound_assertion_signer.public_jwks())?,
    )?;

    let mut pairs = Vec::new();
    for key in [
        "IDP_ISSUER",
        "EXPECTED_SUBJECT_AUD",
        "ACTOR_IDS",
        "CLIENT_IDS",
        "GATEWAY_ACTOR_ID",
        "STS_SIGNING_PROVIDER",
        "STS_SIGNING_KID",
        "STS_SECRETS_DIR",
        "STS_TOKEN_EXCHANGE_MODE",
        "CLIENT_AUTH_POLICY",
        "STS_REPLAY_BACKEND",
        "STS_REVOCATION_BACKEND",
        "STS_HTTP_ADDR",
        "LOG_LEVEL",
        "OBO_STS_KEY_FILE",
        "OBO_STS_ISSUER",
        "IDP_JWKS_FILE",
        "STS_SIGNING_ALG",
        "STS_SUBJECT_TOKEN_SIGNING_ALGS",
    ] {
        pairs.push((
            key.to_string(),
            fixture
                .source
                .get(key)
                .ok_or_else(|| std::io::Error::other("source key missing"))?
                .to_string(),
        ));
    }
    pairs.push((
        "TARGET_POLICY_JSON".to_string(),
        r#"{"api://chat-mcp":{"allowed_scopes":["chat.read"],"default_scopes":["chat.read"],"accepted_token_signing_algs":["ML-DSA-65","RS256"],"pqc_required":true}}"#
            .to_string(),
    ));
    pairs.push(("STS_SIGNING_ALG".to_string(), "ML-DSA-65".to_string()));
    pairs.push(("STS_ALLOW_NON_PQC_INBOUND".to_string(), "true".to_string()));
    pairs.push(("STS_INBOUND_ASSERTION_ALGS".to_string(), "ML-DSA-65".to_string()));
    pairs.push(("OBO_STS_KEY_FILE".to_string(), mldsa_key_file.display().to_string()));
    pairs.push(("ACTOR_JWKS_FILE".to_string(), inbound_assertion_jwks_file.display().to_string()));
    pairs.push(("CLIENT_JWKS_FILE".to_string(), inbound_assertion_jwks_file.display().to_string()));
    let source = ConfigSource::from_pairs(pairs);

    let config = RuntimeConfig::from_source(&source)?;
    assert_eq!(config.sts_signing_alg, "ML-DSA-65");
    assert!(config.pqc_preferred);
    assert!(!config.allow_non_pqc);
    assert!(config.inbound_pqc_preferred);
    assert!(config.allow_non_pqc_inbound);
    assert_eq!(config.inbound_assertion_algs, vec!["ML-DSA-65"]);
    assert_eq!(config.subject_token_signing_algs, vec!["RS256"]);

    let state = build_state_from_source(&source).await?;
    assert_eq!(state.signer.alg(), "ML-DSA-65");
    assert_eq!(state.published_jwks.keys[0].kty, "AKP");
    assert_eq!(state.published_jwks.keys[0].alg, "ML-DSA-65");
    let jwks_json = serde_json::to_value(&state.published_jwks)?;
    assert!(jwks_json["keys"][0].get("priv").is_none());

    let claims = sts_core::MintedClaims::new(
        "http://localhost:8888",
        "user@example.com",
        "api://chat-mcp",
        "chat.read",
        1,
        2,
        "jti-1",
        "chat-mcp",
    );
    let token = state.signer.sign_claims(&claims)?;
    let verified: sts_core::MintedClaims =
        sts_jose::verify_claims_against_jwks(&token, &state.published_jwks)?;
    assert_eq!(verified.sub, "user@example.com");
    assert_eq!(verified.aud, "api://chat-mcp");

    let now = unix_now();
    let subject_token = signed_subject_token(&fixture.subject_signer, now)?;
    let rs256_actor_token = signed_assertion_bound_to_subject(
        &fixture.actor_signer,
        now,
        "actor-rs256-rejected",
        "http://localhost:8888",
        &subject_token,
    )?;
    let rs256_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", rs256_actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let rs256_response = post_token_form(state.clone(), rs256_body).await?;
    assert_eq!(rs256_response.status(), StatusCode::BAD_REQUEST);
    let rs256_body = read_json(rs256_response).await?;
    assert_eq!(rs256_body["error"], "invalid_request");
    assert!(rs256_body.get("access_token").is_none());

    let wrong_actor_token = signed_mldsa_assertion_bound_to_subject(
        &wrong_assertion_signer,
        now,
        "actor-wrong-akp-public-key",
        "http://localhost:8888",
        &subject_token,
    )?;
    let wrong_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", wrong_actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let wrong_response = post_token_form(state.clone(), wrong_body).await?;
    assert_eq!(wrong_response.status(), StatusCode::BAD_REQUEST);
    let wrong_body = read_json(wrong_response).await?;
    assert_eq!(wrong_body["error"], "invalid_request");
    assert!(wrong_body.get("access_token").is_none());

    let metadata_response = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/.well-known/oauth-authorization-server")
                .body(Body::empty())?,
        )
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    assert_eq!(metadata_response.status(), StatusCode::OK);
    let metadata = read_json(metadata_response).await?;
    assert_eq!(
        metadata["token_endpoint_auth_signing_alg_values_supported"],
        serde_json::json!(["ML-DSA-65"])
    );
    assert_eq!(
        metadata["subject_token_signing_alg_values_supported"],
        serde_json::json!(["RS256"])
    );
    assert_eq!(
        metadata["introspection_endpoint_auth_signing_alg_values_supported"],
        serde_json::json!(["ML-DSA-65"])
    );
    assert_eq!(
        metadata["revocation_endpoint_auth_signing_alg_values_supported"],
        serde_json::json!(["ML-DSA-65"])
    );

    let actor_token = signed_mldsa_assertion_bound_to_subject(
        &inbound_assertion_signer,
        now,
        "actor-mldsa-http-route",
        "http://localhost:8888",
        &subject_token,
    )?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let response = post_token_form(state.clone(), body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response_body = read_json(response).await?;
    assert_eq!(response_body["signing_alg_selected"], "ML-DSA-65");
    assert_eq!(response_body["pqc_fallback"], false);
    assert!(response_body.get("pqc_fallback_reason").is_none());
    let token = response_body["access_token"]
        .as_str()
        .ok_or_else(|| std::io::Error::other("access token missing"))?;
    let verified: sts_jose::VerifiedJws<sts_core::MintedClaims> =
        sts_jose::verify_claims_against_jwks_with_header(token, &state.published_jwks)?;
    assert_eq!(verified.alg, "ML-DSA-65");
    assert_eq!(verified.claims.sub, "user@example.com");
    assert_eq!(verified.claims.aud, "api://chat-mcp");
    assert_eq!(verified.claims.scope, "chat.read");
    assert_eq!(
        verified.claims.act.ok_or_else(|| std::io::Error::other("act missing"))?.sub,
        "chat-mcp"
    );

    let introspect_assertion = signed_mldsa_assertion_with_audience(
        &inbound_assertion_signer,
        now,
        "client-mldsa-introspect",
        "http://localhost:8888",
    )?;
    let introspect_body = serde_urlencoded::to_string([
        ("token", token),
        ("token_type_hint", "access_token"),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE),
        ("client_assertion", introspect_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let introspect_response = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/introspect")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(introspect_body))?,
        )
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    assert_eq!(introspect_response.status(), StatusCode::OK);
    let introspect_json = read_json(introspect_response).await?;
    assert_eq!(introspect_json["active"], true);
    assert_eq!(introspect_json["act"]["sub"], "chat-mcp");

    let revoke_assertion = signed_mldsa_assertion_with_audience(
        &inbound_assertion_signer,
        now,
        "client-mldsa-revoke",
        "http://localhost:8888",
    )?;
    let revoke_body = serde_urlencoded::to_string([
        ("token", token),
        ("token_type_hint", "access_token"),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE),
        ("client_assertion", revoke_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let revoke_response = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/revoke")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(revoke_body))?,
        )
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    assert_eq!(revoke_response.status(), StatusCode::OK);

    let revoked_assertion = signed_mldsa_assertion_with_audience(
        &inbound_assertion_signer,
        now,
        "client-mldsa-revoked-introspect",
        "http://localhost:8888",
    )?;
    let revoked_introspect_body = serde_urlencoded::to_string([
        ("token", token),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE),
        ("client_assertion", revoked_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let revoked_introspect_response = router(state.clone())
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/introspect")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(revoked_introspect_body))?,
        )
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    assert_eq!(revoked_introspect_response.status(), StatusCode::OK);
    assert_eq!(read_json(revoked_introspect_response).await?, serde_json::json!({"active": false}));

    let jwks_response = router(state)
        .oneshot(Request::builder().method(Method::GET).uri("/jwks").body(Body::empty())?)
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    assert_eq!(jwks_response.status(), StatusCode::OK);
    let jwks_body = read_json(jwks_response).await?;
    assert_eq!(jwks_body["keys"][0]["kty"], "AKP");
    assert_eq!(jwks_body["keys"][0]["alg"], "ML-DSA-65");
    assert!(jwks_body["keys"][0].get("priv").is_none());
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn bootstrap_rejects_group_writable_signing_key_without_opt_in() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_bootstrap_dir("writable-key")?;
    let source = bootstrap_source(&dir)?;
    fs::set_permissions(dir.join("sts-private.pem"), fs::Permissions::from_mode(0o620))?;
    let err = build_state_from_source(&source)
        .await
        .err()
        .ok_or_else(|| std::io::Error::other("writable key should fail bootstrap"))?;
    assert!(matches!(err, BootstrapError::Io { .. }));
    assert!(err.to_string().contains("group/world-writable"));
    Ok(())
}

#[tokio::test]
async fn bootstrap_rejects_non_loopback_plaintext_bind_without_opt_in() -> TestResult {
    let dir = temp_bootstrap_dir("plain-bind")?;
    let mut pairs = vec![
        ("STS_HTTP_ADDR".to_string(), "0.0.0.0:8888".to_string()),
        ("ALLOW_INSECURE_HTTP_BIND".to_string(), "false".to_string()),
    ];
    let source = bootstrap_source(&dir)?;
    for key in [
        "IDP_ISSUER",
        "EXPECTED_SUBJECT_AUD",
        "ACTOR_IDS",
        "CLIENT_IDS",
        "GATEWAY_ACTOR_ID",
        "STS_SIGNING_PROVIDER",
        "STS_SIGNING_KID",
        "STS_TOKEN_EXCHANGE_MODE",
        "CLIENT_AUTH_POLICY",
        "OBO_STS_ISSUER",
        "OBO_STS_KEY_FILE",
        "IDP_JWKS_FILE",
        "ACTOR_JWKS_FILE",
        "CLIENT_JWKS_FILE",
        "CLIENT_IDS",
        "GATEWAY_ACTOR_ID",
        "STS_SIGNING_PROVIDER",
        "STS_SIGNING_KID",
        "STS_SECRETS_DIR",
        "STS_TOKEN_EXCHANGE_MODE",
        "CLIENT_AUTH_POLICY",
        "STS_REPLAY_BACKEND",
        "STS_REVOCATION_BACKEND",
        "STS_HTTP_ADDR",
        "LOG_LEVEL",
        "TARGET_POLICY_JSON",
        "STS_SIGNING_ALG",
        "STS_SUBJECT_TOKEN_SIGNING_ALGS",
    ] {
        pairs.push((
            key.to_string(),
            source.get(key).ok_or_else(|| std::io::Error::other("source key missing"))?.to_string(),
        ));
    }
    pairs.push(("OBO_STS_ISSUER".to_string(), "http://0.0.0.0:8888".to_string()));
    let source = ConfigSource::from_pairs(pairs);
    let err = bootstrap_check_from_source(&source)
        .await
        .err()
        .ok_or_else(|| std::io::Error::other("plaintext bind should fail"))?;
    assert!(matches!(
        err,
        BootstrapError::Config(_)
            | BootstrapError::InvalidBind { .. }
            | BootstrapError::Jose(_)
            | BootstrapError::Io { .. }
    ));
    Ok(())
}

fn build_test_state(
    audit_hash_chain: bool,
) -> TestResult<(HttpState, RsaJoseSigner, RsaJoseSigner, RsaJoseSigner)> {
    let sts_signer = signer(1, "sts-kid")?;
    let subject_signer = signer(2, "subject-kid")?;
    let actor_signer = signer(3, "chat-mcp-actor-key-1")?;
    let client_signer = signer(4, "chat-mcp-key-1")?;
    let dir = temp_bootstrap_dir("test-state")?;
    let mut pairs = bootstrap_pairs_without_signing_key(&bootstrap_source(&dir)?)?;
    pairs.push((
        "TARGET_POLICY_JSON".to_string(),
        r#"{"api://chat-mcp":{"allowed_scopes":["chat.read","chat.write"],"default_scopes":["chat.read"]}}"#
            .to_string(),
    ));
    pairs.push(("STS_AUDIT_HASH_CHAIN".to_string(), audit_hash_chain.to_string()));
    pairs.push(("STS_SIGNING_ALG".to_string(), "RS256".to_string()));
    pairs.push(("OBO_STS_ISSUER".to_string(), "https://sts.example".to_string()));
    let config = RuntimeConfig::from_source(&ConfigSource::from_pairs(pairs))?;
    let mut config = config;
    config.require_subject_binding = false;
    let state = HttpState::new(
        config,
        sts_signer.clone(),
        subject_signer.public_jwks(),
        actor_signer.public_jwks(),
        client_signer.public_jwks(),
        ReplayPolicy::in_memory(),
    );
    Ok((state, subject_signer, actor_signer, client_signer))
}

fn build_test_state_with_leeways(
    audit_hash_chain: bool,
    clock_skew_leeway: i64,
    dpop_clock_skew_leeway: i64,
) -> TestResult<(HttpState, RsaJoseSigner, RsaJoseSigner, RsaJoseSigner)> {
    let (mut state, subject_signer, actor_signer, client_signer) =
        build_test_state(audit_hash_chain)?;
    state.config.clock_skew_leeway = clock_skew_leeway;
    state.config.dpop_clock_skew_leeway = dpop_clock_skew_leeway;
    Ok((state, subject_signer, actor_signer, client_signer))
}

fn test_state() -> TestResult<(HttpState, RsaJoseSigner, RsaJoseSigner, RsaJoseSigner)> {
    build_test_state(false)
}

fn enable_trusted_gateway_actor_issuer(
    state: &mut HttpState,
    gateway_signer: &RsaJoseSigner,
    issuer: &str,
    allowed_subjects: &[&str],
    allowed_kids: &[&str],
) {
    state.actor_jwks.keys.push(gateway_signer.public_jwks().keys[0].clone());
    state.config.trusted_actor_issuers.insert(
        issuer.to_string(),
        TrustedActorIssuer {
            issuer: issuer.to_string(),
            allowed_actor_subjects: allowed_subjects
                .iter()
                .map(|value| value.to_string())
                .collect(),
            allowed_kids: allowed_kids.iter().map(|value| value.to_string()).collect(),
            require_subject_binding: true,
        },
    );
}

fn test_state_with_audit_chain()
-> TestResult<(HttpState, RsaJoseSigner, RsaJoseSigner, RsaJoseSigner)> {
    build_test_state(true)
}

#[derive(Debug, Clone, Serialize)]
struct DpopProofClaims {
    jti: String,
    htm: String,
    htu: String,
    iat: i64,
}

fn dpop_proof(now: i64, jti: &str, htm: &str, htu: &str) -> TestResult<String> {
    let signing_key = SigningKey::from_slice(&[7_u8; 32])?;
    let verifying_key = signing_key.verifying_key();
    let point = verifying_key.to_encoded_point(false);
    let x = point.x().ok_or_else(|| std::io::Error::other("missing DPoP x coordinate"))?;
    let y = point.y().ok_or_else(|| std::io::Error::other("missing DPoP y coordinate"))?;
    let jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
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

struct FailingReplayHealthStore;

impl ReplayStore for FailingReplayHealthStore {
    fn check_and_record<'a>(
        &'a self,
        _jti: &'a str,
        _exp: i64,
        _now: i64,
    ) -> sts_replay::ReplayFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn health_check(&self) -> sts_replay::ReplayFuture<'_, ()> {
        Box::pin(async {
            Err(ReplayError::new(ReplayErrorKind::StoreFull, "test replay store unavailable"))
        })
    }
}

struct FailingRevocationHealthStore;

impl RevocationStore for FailingRevocationHealthStore {
    fn revoke<'a>(
        &'a self,
        _key: &'a str,
        _exp: i64,
        _now: i64,
        _max_seen: usize,
    ) -> sts_replay::ReplayFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn is_revoked<'a>(&'a self, _key: &'a str, _now: i64) -> sts_replay::ReplayFuture<'a, bool> {
        Box::pin(async { Ok(false) })
    }

    fn health_check(&self) -> sts_replay::ReplayFuture<'_, ()> {
        Box::pin(async {
            Err(ReplayError::new(ReplayErrorKind::StoreFull, "test revocation store unavailable"))
        })
    }
}

#[tokio::test]
async fn readiness_checks_replay_backend_health() -> TestResult {
    let (mut state, _, _, _) = test_state()?;
    assert!(state.is_ready().await);

    state.replay = Arc::new(ReplayPolicy::new(FailingReplayHealthStore));

    assert!(!state.is_ready().await);
    Ok(())
}

#[tokio::test]
async fn readiness_checks_revocation_backend_health() -> TestResult {
    let (mut state, _, _, _) = test_state()?;
    assert!(state.is_ready().await);

    state.revocations =
        Arc::new(RevocationState::new(RevocationPolicy::new(FailingRevocationHealthStore)));

    assert!(!state.is_ready().await);
    Ok(())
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

async fn read_json(response: Response) -> TestResult<Value> {
    let bytes = response.into_body().collect().await?.to_bytes();
    Ok(serde_json::from_slice(&bytes)?)
}

fn signed_subject_token(signer: &RsaJoseSigner, now: i64) -> TestResult<String> {
    Ok(signer.sign_json_claims(&SubjectWireClaims {
        iss: "https://issuer.example/oauth2/default".to_string(),
        sub: "user@example.com".to_string(),
        aud: "api://obo".to_string(),
        scope: "chat.read chat.write".to_string(),
        exp: now + 600,
        iat: now,
    })?)
}

fn signed_assertion(signer: &RsaJoseSigner, now: i64, jti: &str) -> TestResult<String> {
    signed_assertion_with_audience(signer, now, jti, "https://sts.example")
}

fn signed_assertion_with_audience(
    signer: &RsaJoseSigner,
    now: i64,
    jti: &str,
    aud: &str,
) -> TestResult<String> {
    Ok(signer.sign_json_claims(&AssertionWireClaims {
        iss: "chat-mcp".to_string(),
        sub: "chat-mcp".to_string(),
        aud: aud.to_string(),
        exp: now + 300,
        iat: now,
        jti: jti.to_string(),
        sub_tok_hash: None,
    })?)
}

fn signed_gateway_actor_assertion(
    signer: &RsaJoseSigner,
    now: i64,
    jti: &str,
    issuer: &str,
    subject: &str,
    audience: &str,
    subject_token: &str,
) -> TestResult<String> {
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, subject_token.as_bytes());
    Ok(signer.sign_json_claims(&AssertionWireClaims {
        iss: issuer.to_string(),
        sub: subject.to_string(),
        aud: audience.to_string(),
        exp: now + 300,
        iat: now,
        jti: jti.to_string(),
        sub_tok_hash: Some(URL_SAFE_NO_PAD.encode(hash.as_ref())),
    })?)
}

#[cfg(feature = "pqc-openssl-unstable")]
fn signed_assertion_bound_to_subject(
    signer: &RsaJoseSigner,
    now: i64,
    jti: &str,
    aud: &str,
    subject_token: &str,
) -> TestResult<String> {
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, subject_token.as_bytes());
    Ok(signer.sign_json_claims(&AssertionWireClaims {
        iss: "chat-mcp".to_string(),
        sub: "chat-mcp".to_string(),
        aud: aud.to_string(),
        exp: now + 300,
        iat: now,
        jti: jti.to_string(),
        sub_tok_hash: Some(URL_SAFE_NO_PAD.encode(hash.as_ref())),
    })?)
}

#[cfg(feature = "pqc-openssl-unstable")]
fn signed_mldsa_assertion_with_audience(
    signer: &sts_jose::MlDsaJoseSigner,
    now: i64,
    jti: &str,
    aud: &str,
) -> TestResult<String> {
    Ok(signer.sign_json_claims(&AssertionWireClaims {
        iss: "chat-mcp".to_string(),
        sub: "chat-mcp".to_string(),
        aud: aud.to_string(),
        exp: now + 300,
        iat: now,
        jti: jti.to_string(),
        sub_tok_hash: None,
    })?)
}

#[cfg(feature = "pqc-openssl-unstable")]
fn signed_mldsa_assertion_bound_to_subject(
    signer: &sts_jose::MlDsaJoseSigner,
    now: i64,
    jti: &str,
    aud: &str,
    subject_token: &str,
) -> TestResult<String> {
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, subject_token.as_bytes());
    Ok(signer.sign_json_claims(&AssertionWireClaims {
        iss: "chat-mcp".to_string(),
        sub: "chat-mcp".to_string(),
        aud: aud.to_string(),
        exp: now + 300,
        iat: now,
        jti: jti.to_string(),
        sub_tok_hash: Some(URL_SAFE_NO_PAD.encode(hash.as_ref())),
    })?)
}

async fn post_token_form(state: HttpState, body: String) -> TestResult<Response> {
    let response = router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/token")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))?,
        )
        .await?;
    Ok(response)
}

async fn post_token_form_with_dpop(
    state: HttpState,
    body: String,
    proof: &str,
) -> TestResult<Response> {
    let response = router(state)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/token")
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(HeaderName::from_static("dpop"), proof)
                .body(Body::from(body))?,
        )
        .await?;
    Ok(response)
}

#[tokio::test]
async fn metadata_route_advertises_the_public_contract() -> TestResult {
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
    assert_eq!(
        response.headers().get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("public, max-age=300")
    );
    let body = read_json(response).await?;
    assert_eq!(body["issuer"], "https://sts.example");
    assert_eq!(body["token_endpoint"], "https://sts.example/token");
    assert_eq!(body["jwks_uri"], "https://sts.example/jwks");
    assert_eq!(body["introspection_endpoint"], "https://sts.example/introspect");
    assert_eq!(body["revocation_endpoint"], "https://sts.example/revoke");
    assert_eq!(body["subject_token_signing_alg_values_supported"], serde_json::json!(["RS256"]));
    assert!(body.get("protected_resources").is_none());
    assert!(body.get("response_types_supported").is_none());
    Ok(())
}

#[tokio::test]
async fn jwks_route_publishes_the_sts_public_key() -> TestResult {
    let (state, _, _, _) = test_state()?;
    let response = router(state)
        .oneshot(Request::builder().method(Method::GET).uri("/jwks").body(Body::empty())?)
        .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    assert_eq!(body["keys"][0]["kid"], "sts-kid");
    assert_eq!(body["keys"][0]["alg"], "RS256");
    Ok(())
}

#[tokio::test]
async fn token_route_mints_a_delegated_bearer_token() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-jti-1")?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let response = post_token_form(state.clone(), body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body = read_json(response).await?;
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["issued_token_type"], ACCESS_TOKEN_TYPE);
    assert_eq!(body["scope"], "chat.read");
    let token = body["access_token"]
        .as_str()
        .ok_or_else(|| std::io::Error::other("access token missing"))?;
    let minted: sts_core::MintedClaims =
        sts_jose::verify_claims_against_jwks(token, &state.signer.public_jwks())?;
    assert_eq!(minted.sub, "user@example.com");
    assert_eq!(minted.aud, "api://chat-mcp");
    assert_eq!(minted.client_id, "chat-mcp");
    assert_eq!(minted.act.ok_or_else(|| std::io::Error::other("act missing"))?.sub, "chat-mcp");
    Ok(())
}

#[tokio::test]
async fn token_route_emits_audit_event_on_allow() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state_with_audit_chain()?;

    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-jti-audit-allow")?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let response = post_token_form(state.clone(), body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let response = read_json(response).await?;
    let token = response["access_token"]
        .as_str()
        .ok_or_else(|| std::io::Error::other("access token missing"))?;
    let minted: sts_core::MintedClaims =
        sts_jose::verify_claims_against_jwks(token, &state.signer.public_jwks())?;
    assert_eq!(state.audit_chain_sequence(), Some(1));
    assert!(state.audit_chain_previous_hash().is_some());

    let events = state.audit_events();
    assert_eq!(events.len(), 1, "exactly one exchange audit event must be emitted");
    let event = &events[0];
    assert_eq!(event.decision, "allow");
    assert_eq!(event.mode, "delegation");
    assert_ne!(event.subject_sub_sha256_prefix.as_deref(), Some("user@example.com"));
    assert_ne!(event.actor_sub_sha256_prefix.as_deref(), Some("chat-mcp"));
    assert_eq!(
        event.subject_sub_sha256_prefix.as_deref(),
        Some(sha256_hex_prefix("user@example.com").as_str())
    );
    assert_eq!(
        event.actor_sub_sha256_prefix.as_deref(),
        Some(sha256_hex_prefix("chat-mcp").as_str())
    );
    assert_eq!(event.client_id.as_deref(), Some("chat-mcp"));
    assert_eq!(event.target.as_deref(), Some("api://chat-mcp"));
    assert_eq!(event.scope.as_deref(), Some("chat.read"));
    assert_ne!(
        event.jti_sha256_prefix.as_deref(),
        Some(minted.jti.as_str()),
        "audit event must not store the raw issued jti"
    );
    let expected_jti_fingerprint =
        hex_lower(&Sha256::digest(minted.jti.as_bytes()))[..16].to_string();
    assert_eq!(event.jti_sha256_prefix.as_deref(), Some(expected_jti_fingerprint.as_str()));
    Ok(())
}

#[tokio::test]
async fn token_route_emits_audit_event_on_deny() -> TestResult {
    let (state, subject_signer, _, _) = test_state_with_audit_chain()?;

    let subject_token = signed_subject_token(&subject_signer, unix_now())?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let response = post_token_form(state.clone(), body).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    assert_eq!(state.audit_chain_sequence(), Some(1));
    assert!(state.audit_chain_previous_hash().is_some());

    let events = state.audit_events();
    assert_eq!(events.len(), 1, "exactly one exchange audit event must be emitted");
    let event = &events[0];
    assert_eq!(event.decision, "deny");
    assert_eq!(event.mode, "impersonation");
    assert!(event.subject_sub_sha256_prefix.is_none());
    assert!(event.actor_sub_sha256_prefix.is_none());
    assert!(event.client_id.is_none());
    assert_eq!(event.target.as_deref(), Some("api://chat-mcp"));
    assert!(event.scope.is_none());
    assert!(event.jti_sha256_prefix.is_none());
    Ok(())
}

#[tokio::test]
async fn token_route_uses_dpop_leeway_separately() -> TestResult {
    let now = unix_now();
    let future = now + 10;
    let (state_strict, subject_signer, actor_signer, _) =
        build_test_state_with_leeways(false, 120, 0)?;

    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-jti-dpop-leeway-strict")?;
    let strict_proof =
        dpop_proof(future, "dpop-leeway-strict", "POST", "https://sts.example/token")?;
    let strict_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let strict_response =
        post_token_form_with_dpop(state_strict.clone(), strict_body, strict_proof.as_str()).await?;
    assert_eq!(strict_response.status(), StatusCode::BAD_REQUEST);
    let strict_body = read_json(strict_response).await?;
    assert_eq!(strict_body["error"], "invalid_dpop_proof");
    assert!(strict_body["error_description"].as_str().unwrap_or("").contains("iat"));

    let (state_tolerant, subject_signer, actor_signer, _) =
        build_test_state_with_leeways(false, 120, 30)?;
    let tolerant_subject_token = signed_subject_token(&subject_signer, now)?;
    let tolerant_actor_token = signed_assertion(&actor_signer, now, "actor-jti-dpop-leeway-ok")?;
    let tolerant_proof = dpop_proof(future, "dpop-leeway-ok", "POST", "https://sts.example/token")?;
    let tolerant_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", tolerant_subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", tolerant_actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let tolerant_response =
        post_token_form_with_dpop(state_tolerant, tolerant_body, &tolerant_proof).await?;
    assert_eq!(tolerant_response.status(), StatusCode::OK);
    Ok(())
}

#[tokio::test]
async fn audit_events_chain_advances_per_exchange() -> TestResult {
    let (state, subject_signer, actor_signer, _) = test_state_with_audit_chain()?;

    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-jti-chain-1")?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let first = post_token_form(state.clone(), body).await?;
    assert_eq!(first.status(), StatusCode::OK);

    let first_hash = state.audit_chain_previous_hash().ok_or_else(|| {
        std::io::Error::other("audit chain hash should exist after first exchange")
    })?;

    let actor_token_2 = signed_assertion(&actor_signer, now, "actor-jti-chain-2")?;
    let second_body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token_2.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let second = post_token_form(state.clone(), second_body).await?;
    assert_eq!(second.status(), StatusCode::OK);

    assert_eq!(state.audit_chain_sequence(), Some(2));
    assert_eq!(state.audit_chain_event_count(), 2);
    let second_hash = state.audit_chain_previous_hash().ok_or_else(|| {
        std::io::Error::other("audit chain hash should exist after second exchange")
    })?;
    assert_ne!(first_hash, second_hash);
    assert_eq!(state.audit_events().len(), 2);
    Ok(())
}

#[tokio::test]
async fn token_route_accepts_private_key_jwt_client_auth_with_actor_delegation() -> TestResult {
    let (state, subject_signer, actor_signer, client_signer) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-jti-private-key-jwt")?;
    let client_assertion = signed_assertion(&client_signer, now, "client-jti-1")?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let response = post_token_form(state.clone(), body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    let token = body["access_token"]
        .as_str()
        .ok_or_else(|| std::io::Error::other("access token missing"))?;
    let minted: sts_core::MintedClaims =
        sts_jose::verify_claims_against_jwks(token, &state.signer.public_jwks())?;
    assert_eq!(minted.sub, "user@example.com");
    assert_eq!(minted.client_id, "chat-mcp");
    assert_eq!(minted.act.ok_or_else(|| std::io::Error::other("act missing"))?.sub, "chat-mcp");
    Ok(())
}

#[tokio::test]
async fn token_route_accepts_trusted_gateway_issued_actor_assertion() -> TestResult {
    let (mut state, subject_signer, _, _) = test_state()?;
    let gateway_signer = signer(7, "agentgateway-key-1")?;
    let gateway_issuer = "https://agentgateway.example.com/actors";
    enable_trusted_gateway_actor_issuer(
        &mut state,
        &gateway_signer,
        gateway_issuer,
        &["chat-mcp"],
        &["agentgateway-key-1"],
    );
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_gateway_actor_assertion(
        &gateway_signer,
        now,
        "gateway-actor-jti-1",
        gateway_issuer,
        "chat-mcp",
        "https://sts.example",
        &subject_token,
    )?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let response = post_token_form(state.clone(), body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    let token = body["access_token"]
        .as_str()
        .ok_or_else(|| std::io::Error::other("access token missing"))?;
    let minted: sts_core::MintedClaims =
        sts_jose::verify_claims_against_jwks(token, &state.signer.public_jwks())?;
    assert_eq!(minted.sub, "user@example.com");
    assert_eq!(minted.aud, "api://chat-mcp");
    assert_eq!(minted.client_id, "chat-mcp");
    assert_eq!(minted.act.ok_or_else(|| std::io::Error::other("act missing"))?.sub, "chat-mcp");
    Ok(())
}

#[tokio::test]
async fn token_route_rejects_trusted_gateway_actor_duplicate_kid_jwks() -> TestResult {
    let (mut state, subject_signer, _, _) = test_state()?;
    let gateway_signer = signer(71, "agentgateway-key-1")?;
    let attacker_signer = signer(72, "agentgateway-key-1")?;
    let gateway_issuer = "https://agentgateway.example.com/actors";
    enable_trusted_gateway_actor_issuer(
        &mut state,
        &gateway_signer,
        gateway_issuer,
        &["chat-mcp"],
        &["agentgateway-key-1"],
    );
    state.actor_jwks.keys.insert(0, attacker_signer.public_jwks().keys[0].clone());
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_gateway_actor_assertion(
        &attacker_signer,
        now,
        "gateway-actor-jti-duplicate-kid",
        gateway_issuer,
        "chat-mcp",
        "https://sts.example",
        &subject_token,
    )?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(body["error_description"], "actor_token is malformed or invalid");
    Ok(())
}

#[tokio::test]
async fn token_route_rejects_trusted_gateway_actor_subject_not_allowed() -> TestResult {
    let (mut state, subject_signer, _, _) = test_state()?;
    state.config.actor_ids.insert("servicenow-mcp".to_string());
    let gateway_signer = signer(8, "agentgateway-key-1")?;
    let gateway_issuer = "https://agentgateway.example.com/actors";
    enable_trusted_gateway_actor_issuer(
        &mut state,
        &gateway_signer,
        gateway_issuer,
        &["chat-mcp"],
        &["agentgateway-key-1"],
    );
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_gateway_actor_assertion(
        &gateway_signer,
        now,
        "gateway-actor-jti-unallowed-sub",
        gateway_issuer,
        "servicenow-mcp",
        "https://sts.example",
        &subject_token,
    )?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(body["error_description"], "actor identity not permitted for trusted actor issuer");
    Ok(())
}

#[tokio::test]
async fn token_route_rejects_trusted_gateway_actor_assertion_wrong_kid() -> TestResult {
    let (mut state, subject_signer, _, _) = test_state()?;
    let gateway_signer = signer(9, "other-gateway-key-1")?;
    let gateway_issuer = "https://agentgateway.example.com/actors";
    enable_trusted_gateway_actor_issuer(
        &mut state,
        &gateway_signer,
        gateway_issuer,
        &["chat-mcp"],
        &["agentgateway-key-1"],
    );
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_gateway_actor_assertion(
        &gateway_signer,
        now,
        "gateway-actor-jti-wrong-kid",
        gateway_issuer,
        "chat-mcp",
        "https://sts.example",
        &subject_token,
    )?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(body["error_description"], "actor_token is malformed or invalid");
    Ok(())
}

#[tokio::test]
async fn token_route_rejects_trusted_gateway_actor_assertion_replay() -> TestResult {
    let (mut state, subject_signer, _, _) = test_state()?;
    let gateway_signer = signer(10, "agentgateway-key-1")?;
    let gateway_issuer = "https://agentgateway.example.com/actors";
    enable_trusted_gateway_actor_issuer(
        &mut state,
        &gateway_signer,
        gateway_issuer,
        &["chat-mcp"],
        &["agentgateway-key-1"],
    );
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_gateway_actor_assertion(
        &gateway_signer,
        now,
        "gateway-actor-jti-replay",
        gateway_issuer,
        "chat-mcp",
        "https://sts.example",
        &subject_token,
    )?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let first = post_token_form(state.clone(), body.clone()).await?;
    assert_eq!(first.status(), StatusCode::OK);
    let replay = post_token_form(state, body).await?;
    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    let body = read_json(replay).await?;
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(body["error_description"], "actor_token replay detected");
    Ok(())
}

#[tokio::test]
async fn token_route_mints_impersonation_token_without_act() -> TestResult {
    let (mut state, subject_signer, _, client_signer) = test_state()?;
    state.config.token_exchange_mode = TokenExchangeMode::Impersonation;
    allow_impersonation_anywhere(&mut state, "chat-mcp");
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let client_assertion = signed_assertion(&client_signer, now, "client-jti-impersonation")?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let response = post_token_form(state.clone(), body).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let body = read_json(response).await?;
    let token = body["access_token"]
        .as_str()
        .ok_or_else(|| std::io::Error::other("access token missing"))?;
    let minted: sts_core::MintedClaims =
        sts_jose::verify_claims_against_jwks(token, &state.signer.public_jwks())?;
    assert_eq!(minted.sub, "user@example.com");
    assert_eq!(minted.client_id, "chat-mcp");
    assert!(minted.act.is_none());
    Ok(())
}

#[tokio::test]
async fn token_route_rejects_client_assertion_client_id_mismatch() -> TestResult {
    let (state, subject_signer, actor_signer, client_signer) = test_state()?;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-jti-mismatch")?;
    let client_assertion = signed_assertion(&client_signer, now, "client-jti-mismatch")?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "other-client"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_client");
    let description = body["error_description"].as_str().unwrap_or("");
    assert_eq!(description, "client authentication failed");
    Ok(())
}

#[tokio::test]
async fn token_route_rejects_client_assertion_signed_by_another_client_key() -> TestResult {
    let (mut state, subject_signer, actor_signer, client_signer) = test_state()?;
    let other_client_signer = signer(5, "other-client-key-1")?;
    state.config.client_ids.insert("other-client".to_string());
    state.client_jwks = JwksDocument::new(vec![
        client_signer.public_jwks().keys[0].clone(),
        other_client_signer.public_jwks().keys[0].clone(),
    ]);
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token = signed_assertion(&actor_signer, now, "actor-jti-cross-client-kid")?;
    let client_assertion =
        signed_assertion(&other_client_signer, now, "client-jti-cross-client-kid")?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_client");
    let description = body["error_description"].as_str().unwrap_or("");
    assert_eq!(description, "client authentication failed");
    Ok(())
}

#[tokio::test]
async fn token_route_rejects_actor_token_signed_by_cross_domain_client_key() -> TestResult {
    let (mut state, subject_signer, actor_signer, _) = test_state()?;
    let client_domain_signer = signer(6, "chat-mcp-svc-key-1")?;
    state.config.client_ids.insert("chat-mcp-svc".to_string());
    state.actor_jwks = JwksDocument::new(vec![
        actor_signer.public_jwks().keys[0].clone(),
        client_domain_signer.public_jwks().keys[0].clone(),
    ]);
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let actor_token =
        signed_assertion(&client_domain_signer, now, "actor-jti-cross-domain-client-key")?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("actor_token", actor_token.as_str()),
        ("actor_token_type", JWT_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("scope", "chat.read"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    let description = body["error_description"].as_str().unwrap_or("");
    assert_eq!(description, "actor_token is malformed or invalid");
    Ok(())
}

#[tokio::test]
async fn token_route_rejects_private_key_jwt_delegation_without_actor_token() -> TestResult {
    let (state, subject_signer, _, client_signer) = test_state()?;
    let mut state = state;
    state.config.token_exchange_mode = TokenExchangeMode::Delegation;
    let now = unix_now();
    let subject_token = signed_subject_token(&subject_signer, now)?;
    let client_assertion = signed_assertion(&client_signer, now, "client-jti-no-actor")?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
        ("client_assertion_type", CLIENT_ASSERTION_TYPE),
        ("client_assertion", client_assertion.as_str()),
        ("client_id", "chat-mcp"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(body["error_description"], "actor_token required for delegation");
    Ok(())
}

#[tokio::test]
async fn token_route_rejects_missing_target_before_actor_token_requirement() -> TestResult {
    let (mut state, subject_signer, _, _) = test_state()?;
    state.config.token_exchange_mode = TokenExchangeMode::Delegation;
    let subject_token = signed_subject_token(&subject_signer, unix_now())?;

    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;

    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_target");
    assert_eq!(body["error_description"], "no target audience supplied");
    Ok(())
}

#[tokio::test]
async fn token_route_rejects_missing_actor_token() -> TestResult {
    let (state, subject_signer, _, _) = test_state()?;
    let subject_token = signed_subject_token(&subject_signer, unix_now())?;
    let body = serde_urlencoded::to_string([
        ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
        ("subject_token", subject_token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "api://chat-mcp"),
    ])
    .map_err(|e| std::io::Error::other(e.to_string()))?;
    let response = post_token_form(state, body).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers().get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body = read_json(response).await?;
    assert_eq!(body["error"], "invalid_client");
    Ok(())
}
