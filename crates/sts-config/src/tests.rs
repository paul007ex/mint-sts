use super::*;
use crate::policy::{load_target_policy_from_source, parse_impersonation_policy};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn missing_issuer_is_rejected() {
    let source = ConfigSource::from_pairs([
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
    ]);
    let err = require_issuer(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::MissingEnv);
}

#[test]
fn target_policy_defaults_to_empty() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
    ]);
    let policy = load_target_policy_from_source(&source)?;
    assert!(policy.targets.is_empty());
    Ok(())
}

#[test]
fn target_policy_rejects_scalar_scopes() {
    let source = ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        (
            "TARGET_POLICY_JSON",
            r#"{"api://chat-mcp":{"allowed_scopes":"oops","default_scopes":[]}}"#,
        ),
    ]);
    let err = load_target_policy_from_source(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidPolicy);
}

#[test]
fn target_policy_parses_pqc_signing_capabilities() -> TestResult {
    let source = ConfigSource::from_pairs([(
        "TARGET_POLICY_JSON",
        r#"{"api://pqc-vpn":{"scopes":["vpn.connect"],"accepted_token_signing_algs":["ML-DSA-65","RS256"],"pqc_required":true}}"#,
    )]);
    let policy = load_target_policy_from_source(&source)?;
    let entry = policy.get("api://pqc-vpn").ok_or("target missing")?;
    assert!(entry.allowed_scopes.contains("vpn.connect"));
    assert!(entry.accepted_token_signing_algs.contains("ML-DSA-65"));
    assert!(entry.accepted_token_signing_algs.contains("RS256"));
    assert!(entry.pqc_required);
    Ok(())
}

#[test]
fn target_policy_rejects_invalid_pqc_signing_capabilities() {
    let source = ConfigSource::from_pairs([(
        "TARGET_POLICY_JSON",
        r#"{"api://pqc-vpn":{"allowed_scopes":["vpn.connect"],"accepted_token_signing_algs":[""]}}"#,
    )]);
    let err = load_target_policy_from_source(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidPolicy);
}

#[test]
fn impersonation_policy_parses_targets_and_subjects() -> TestResult {
    let source = ConfigSource::from_pairs([(
        "IMPERSONATION_POLICY_JSON",
        r#"{"chat-mcp":{"targets":["api://tool"],"subjects":["alice@example.com"]}}"#,
    )]);
    let policy = parse_impersonation_policy(&source)?;
    let entry = policy.clients.get("chat-mcp").ok_or("entry missing")?;
    assert!(entry.targets.allows("api://tool"));
    assert!(!entry.targets.allows("api://other"));
    assert!(entry.subjects.allows("alice@example.com"));
    assert!(!entry.subjects.allows("bob@example.com"));
    Ok(())
}

#[test]
fn impersonation_policy_parses_star_subjects() -> TestResult {
    let source = ConfigSource::from_pairs([(
        "IMPERSONATION_POLICY_JSON",
        r#"{"chat-mcp":{"targets":["api://tool"],"subjects":"*"}}"#,
    )]);
    let policy = parse_impersonation_policy(&source)?;
    let entry = policy.clients.get("chat-mcp").ok_or("entry missing")?;
    assert!(entry.targets.allows("api://tool"));
    assert!(entry.subjects.allows("anyone@example.com"));
    Ok(())
}

#[test]
fn impersonation_policy_rejects_invalid_entry_type() {
    let source = ConfigSource::from_pairs([("IMPERSONATION_POLICY_JSON", r#"{"chat-mcp":"bad"}"#)]);
    let err = parse_impersonation_policy(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidPolicy);
}

#[test]
fn runtime_config_loads_a_minimal_valid_env() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        (
            "TARGET_POLICY_JSON",
            r#"{"api://chat-mcp":{"allowed_scopes":["chat.read"],"default_scopes":["chat.read"]}}"#,
        ),
    ]);
    let cfg = RuntimeConfig::from_source(&source)?;
    assert_eq!(cfg.idp_issuer, "https://issuer.example/oauth2/default");
    assert!(cfg.expected_subject_aud.contains("api://obo"));
    assert_eq!(cfg.actor_id, "chat-mcp");
    assert_eq!(cfg.target_policy.targets.len(), 1);
    assert_eq!(cfg.client_ids.len(), 1);
    assert_eq!(cfg.our_kid, DEFAULT_KID);
    assert_eq!(cfg.sts_signing_provider, "file");
    assert_eq!(cfg.sts_signing_alg, DEFAULT_STS_SIGNING_ALG);
    assert!(cfg.pqc_preferred);
    assert!(!cfg.allow_non_pqc);
    assert_eq!(cfg.pqc_preferred_algs, vec!["ML-DSA-65", "ML-DSA-87", "ML-DSA-44"]);
    assert!(cfg.inbound_pqc_preferred);
    assert!(!cfg.allow_non_pqc_inbound);
    assert_eq!(cfg.inbound_assertion_algs, vec!["ML-DSA-65"]);
    assert!(cfg.sts_signing_public_jwks_file.is_none());
    assert!(cfg.mock_external_signer_key_file.is_none());
    assert_eq!(cfg.replay_backend, ReplayBackend::Memory);
    Ok(())
}

#[test]
fn runtime_config_allows_explicit_classical_compatibility_override() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        ("STS_SIGNING_ALG", "RS256"),
        ("STS_PQC_PREFERRED", "false"),
        ("STS_ALLOW_NON_PQC", "true"),
        ("STS_INBOUND_PQC_PREFERRED", "false"),
        ("STS_ALLOW_NON_PQC_INBOUND", "true"),
        ("STS_INBOUND_ASSERTION_ALGS", "RS256"),
    ]);
    let cfg = RuntimeConfig::from_source(&source)?;
    assert_eq!(cfg.sts_signing_alg, "RS256");
    assert!(!cfg.pqc_preferred);
    assert!(cfg.allow_non_pqc);
    assert!(!cfg.inbound_pqc_preferred);
    assert!(cfg.allow_non_pqc_inbound);
    assert_eq!(cfg.inbound_assertion_algs, vec!["RS256"]);
    Ok(())
}

#[test]
fn runtime_config_pqc_preferred_defaults_to_no_non_pqc_downgrade() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        ("STS_PQC_PREFERRED", "true"),
        ("STS_PQC_PREFERRED_ALGS", "ML-DSA-87,ML-DSA-65"),
    ]);
    let cfg = RuntimeConfig::from_source(&source)?;
    assert!(cfg.pqc_preferred);
    assert!(!cfg.allow_non_pqc);
    assert_eq!(cfg.pqc_preferred_algs, vec!["ML-DSA-87", "ML-DSA-65"]);
    Ok(())
}

#[test]
fn runtime_config_can_explicitly_allow_non_pqc_fallback() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        ("STS_PQC_PREFERRED", "true"),
        ("STS_ALLOW_NON_PQC", "true"),
    ]);
    let cfg = RuntimeConfig::from_source(&source)?;
    assert!(cfg.pqc_preferred);
    assert!(cfg.allow_non_pqc);
    Ok(())
}

#[test]
fn runtime_config_parses_pqc_inbound_assertion_policy() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        ("STS_ALLOW_NON_PQC_INBOUND", "true"),
        ("STS_INBOUND_ASSERTION_ALGS", "ML-DSA-65,RS256,ML-DSA-65"),
    ]);
    let cfg = RuntimeConfig::from_source(&source)?;
    assert!(cfg.inbound_pqc_preferred);
    assert!(cfg.allow_non_pqc_inbound);
    assert_eq!(cfg.inbound_assertion_algs, vec!["ML-DSA-65", "RS256"]);
    Ok(())
}

#[test]
fn runtime_config_rejects_rs256_inbound_without_explicit_compatibility() {
    let source = ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        ("STS_INBOUND_ASSERTION_ALGS", "RS256"),
    ]);
    let err = RuntimeConfig::from_source(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("STS_INBOUND_ASSERTION_ALGS"));
    assert!(err.message.contains("STS_ALLOW_NON_PQC_INBOUND=true"));
}

#[test]
fn runtime_config_parses_external_signing_metadata() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        ("STS_SIGNING_PROVIDER", "mock-external"),
        ("STS_SIGNING_KID", "external-kid-1"),
        ("STS_SIGNING_PUBLIC_JWKS_FILE", "/run/sts/signing-public.json"),
        ("STS_MOCK_EXTERNAL_SIGNER_KEY_FILE", "/run/sts/mock-private.json"),
    ]);
    let cfg = RuntimeConfig::from_source(&source)?;
    assert_eq!(cfg.sts_signing_provider, "mock-external");
    assert_eq!(cfg.our_kid, "external-kid-1");
    assert_eq!(
        cfg.sts_signing_public_jwks_file,
        Some(PathBuf::from("/run/sts/signing-public.json"))
    );
    assert_eq!(
        cfg.mock_external_signer_key_file,
        Some(PathBuf::from("/run/sts/mock-private.json"))
    );
    Ok(())
}

#[test]
fn replay_backend_file_requires_directory() {
    let source = ConfigSource::from_pairs([("STS_REPLAY_BACKEND", "file")]);
    let err = parse_replay_backend(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::MissingEnv);
    assert_eq!(err.key.as_deref(), Some("STS_REPLAY_DIR"));
}

#[test]
fn replay_backend_file_parses_directory() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("STS_REPLAY_BACKEND", "file"),
        ("STS_REPLAY_DIR", "/var/lib/qumint-sts/replay"),
    ]);
    let backend = parse_replay_backend(&source)?;
    assert_eq!(backend, ReplayBackend::File { dir: PathBuf::from("/var/lib/qumint-sts/replay") });
    Ok(())
}

#[test]
fn runtime_config_parses_replay_backend_from_full_config() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        ("STS_REPLAY_BACKEND", "file"),
        ("STS_REPLAY_DIR", "/var/lib/qumint-sts/replay"),
    ]);
    let cfg = RuntimeConfig::from_source(&source)?;
    assert_eq!(
        cfg.replay_backend,
        ReplayBackend::File { dir: PathBuf::from("/var/lib/qumint-sts/replay") }
    );
    Ok(())
}

fn minimal_source_with_sts_issuer(issuer: &str) -> ConfigSource {
    ConfigSource::from_pairs([
        ("IDP_ISSUER", "https://issuer.example/oauth2/default"),
        ("EXPECTED_SUBJECT_AUD", "api://obo"),
        ("ACTOR_IDS", "chat-mcp"),
        ("OBO_STS_ISSUER", issuer),
    ])
}

#[test]
fn runtime_config_rejects_unsafe_sts_issuer_components() {
    for issuer in ["https://sts.example/?q=1", "https://sts.example#fragment", "http://sts.example"]
    {
        let err = RuntimeConfig::from_source(&minimal_source_with_sts_issuer(issuer))
            .expect_err("unsafe issuer must fail config load");
        assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
        assert_eq!(err.key.as_deref(), Some("OBO_STS_ISSUER"));
    }
}

#[test]
fn runtime_config_canonicalizes_https_and_loopback_http_sts_issuers() -> TestResult {
    for (raw, expected) in [
        ("https://sts.example/", "https://sts.example"),
        ("http://localhost:8888/", "http://localhost:8888"),
        ("http://127.0.0.1:9000/", "http://127.0.0.1:9000"),
        ("http://[::1]:9000/", "http://[::1]:9000"),
    ] {
        let cfg = RuntimeConfig::from_source(&minimal_source_with_sts_issuer(raw))?;
        assert_eq!(cfg.our_issuer, expected);
    }
    Ok(())
}
