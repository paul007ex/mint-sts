use super::*;
use crate::policy::{
    load_target_policy_from_source, parse_impersonation_policy, parse_trusted_actor_issuers,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn no_redis_tls() -> RedisTlsConfig {
    RedisTlsConfig { ca_file: None, client_cert_file: None, client_key_file: None }
}

fn runtime_config_source(overrides: &[(&str, &str)], omitted: &[&str]) -> ConfigSource {
    let mut pairs: Vec<(&str, String)> = vec![
        ("IDP_ISSUER", "https://issuer.example/oauth2/default".to_string()),
        ("EXPECTED_SUBJECT_AUD", "api://obo".to_string()),
        ("ACTOR_IDS", "chat-mcp".to_string()),
        ("CLIENT_IDS", "chat-mcp-client".to_string()),
        ("STS_TOKEN_EXCHANGE_MODE", "both".to_string()),
        ("CLIENT_AUTH_POLICY", "auto".to_string()),
        ("STS_REPLAY_BACKEND", "memory".to_string()),
        ("STS_REVOCATION_BACKEND", "memory".to_string()),
        ("STS_SIGNING_KID", "mint-sts-key-1".to_string()),
        ("STS_SECRETS_DIR", "/tmp/sts-secrets".to_string()),
        ("ACTOR_JWKS_FILE", "/tmp/actor-jwks.json".to_string()),
        ("OBO_STS_KEY_FILE", "/tmp/obo-sts-key.pem".to_string()),
        ("CLIENT_JWKS_FILE", "/tmp/client-jwks.json".to_string()),
        ("GATEWAY_ACTOR_ID", "chat-mcp".to_string()),
        ("STS_SIGNING_PROVIDER", "file".to_string()),
        ("OBO_STS_ISSUER", "https://sts.example".to_string()),
        ("STS_HTTP_ADDR", "127.0.0.1:8080".to_string()),
        ("LOG_LEVEL", "info".to_string()),
        ("STS_SIGNING_ALG", "ML-DSA-87".to_string()),
        ("STS_SUBJECT_TOKEN_SIGNING_ALGS", "ML-DSA-87".to_string()),
        (
            "TARGET_POLICY_JSON",
            r#"{"api://chat-mcp":{"allowed_scopes":["chat.read"],"default_scopes":["chat.read"]}}"#
                .to_string(),
        ),
    ];

    for omitted_key in omitted {
        pairs.retain(|(key, _)| key != omitted_key);
    }

    for (key, value) in overrides {
        if let Some(existing) = pairs.iter_mut().find(|(existing_key, _)| existing_key == key) {
            existing.1 = (*value).to_string();
        } else {
            pairs.push((*key, (*value).to_string()));
        }
    }

    ConfigSource::from_pairs(pairs)
}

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
fn external_issuers_keep_their_trailing_slash() -> TestResult {
    let issuer = "https://issuer.example/auth/v1/";
    for (key, omitted) in [("IDP_ISSUER", &[][..]), ("OKTA_ISSUER", &["IDP_ISSUER"][..])] {
        let source = runtime_config_source(
            &[(key, issuer), ("OBO_STS_ISSUER", "https://sts.example/")],
            omitted,
        );
        let config = RuntimeConfig::from_source(&source)?;
        assert_eq!(config.idp_issuer, issuer);
        assert_eq!(config.our_issuer, "https://sts.example");
    }
    Ok(())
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
        r#"{"api://pqc-vpn":{"scopes":["vpn.connect"],"accepted_token_signing_algs":["ML-DSA-87","RS256"],"pqc_required":true}}"#,
    )]);
    let policy = load_target_policy_from_source(&source)?;
    let entry = policy.get("api://pqc-vpn").ok_or("target missing")?;
    assert!(entry.allowed_scopes.contains("vpn.connect"));
    assert!(entry.accepted_token_signing_algs.contains("ML-DSA-87"));
    assert!(entry.accepted_token_signing_algs.contains("RS256"));
    assert!(entry.pqc_required);
    assert!(!entry.require_dpop);
    Ok(())
}

#[test]
fn target_policy_parses_require_dpop() -> TestResult {
    let source = ConfigSource::from_pairs([(
        "TARGET_POLICY_JSON",
        r#"{"api://chat-mcp":{"allowed_scopes":["chat.read"],"require_dpop":true}}"#,
    )]);
    let policy = load_target_policy_from_source(&source)?;
    let entry = policy.get("api://chat-mcp").ok_or("target missing")?;
    assert!(entry.require_dpop);
    Ok(())
}

#[test]
fn target_policy_rejects_non_boolean_require_dpop() {
    let source = ConfigSource::from_pairs([(
        "TARGET_POLICY_JSON",
        r#"{"api://chat-mcp":{"allowed_scopes":["chat.read"],"require_dpop":"yes"}}"#,
    )]);
    let err = load_target_policy_from_source(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidPolicy);
    assert!(err.message.contains("require_dpop must be a boolean"));
}

#[test]
fn target_policy_parses_actor_and_client_bindings() -> TestResult {
    let source = ConfigSource::from_pairs([(
        "TARGET_POLICY_JSON",
        r#"{"api://servicenow-mcp":{"allowed_scopes":["servicenow.read"],"allowed_actors":["servicenow-mcp"],"allowed_clients":["agentgateway"]}}"#,
    )]);
    let policy = load_target_policy_from_source(&source)?;
    let entry = policy.get("api://servicenow-mcp").ok_or("target missing")?;
    assert!(entry.allowed_actors.contains("servicenow-mcp"));
    assert!(!entry.allowed_actors.contains("databricks-mcp"));
    assert!(entry.allowed_clients.contains("agentgateway"));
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
fn trusted_actor_issuer_policy_parses_explicit_gateway_profile() -> TestResult {
    let source = ConfigSource::from_pairs([(
        "TRUSTED_ACTOR_ISSUERS_JSON",
        r#"{"https://agentgateway.example.com/actors/":{"allowed_actor_subjects":["chat-mcp"],"allowed_kids":["agentgateway-key-1"],"require_subject_binding":true}}"#,
    )]);
    let issuers = parse_trusted_actor_issuers(&source)?;
    assert!(!issuers.contains_key("https://agentgateway.example.com/actors"));
    let issuer = issuers.get("https://agentgateway.example.com/actors/").ok_or("issuer missing")?;
    assert!(issuer.allowed_actor_subjects.contains("chat-mcp"));
    assert!(issuer.allowed_kids.contains("agentgateway-key-1"));
    assert!(issuer.require_subject_binding);
    Ok(())
}

#[test]
fn trusted_actor_issuer_policy_requires_allowed_kids() {
    let source = ConfigSource::from_pairs([(
        "TRUSTED_ACTOR_ISSUERS_JSON",
        r#"{"https://agentgateway.example.com/actors":{"allowed_actor_subjects":["chat-mcp"]}}"#,
    )]);
    let err = parse_trusted_actor_issuers(&source).unwrap_err();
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
fn impersonation_policy_parses_star_subjects_array() -> TestResult {
    let source = ConfigSource::from_pairs([(
        "IMPERSONATION_POLICY_JSON",
        r#"{"chat-mcp":{"targets":["api://tool"],"subjects":["*"]}}"#,
    )]);
    let policy = parse_impersonation_policy(&source)?;
    let entry = policy.clients.get("chat-mcp").ok_or("entry missing")?;
    assert!(entry.subjects.allows("anyone@example.com"));
    assert!(entry.targets.allows("api://tool"));
    Ok(())
}

#[test]
fn impersonation_policy_parses_mixed_star_as_literal_entries() -> TestResult {
    let source = ConfigSource::from_pairs([(
        "IMPERSONATION_POLICY_JSON",
        r#"{"chat-mcp":{"targets":["api://tool","*"],"subjects":["alice","*","bob"]}}"#,
    )]);
    let policy = parse_impersonation_policy(&source)?;
    let entry = policy.clients.get("chat-mcp").ok_or("entry missing")?;
    assert!(entry.targets.allows("api://tool"));
    assert!(!entry.targets.allows("api://other"));
    assert!(entry.subjects.allows("alice"));
    assert!(!entry.subjects.allows("carol"));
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
    let source = runtime_config_source(&[], &[]);
    let cfg = RuntimeConfig::from_source(&source)?;
    assert_eq!(cfg.idp_issuer, "https://issuer.example/oauth2/default");
    assert!(cfg.expected_subject_aud.contains("api://obo"));
    assert_eq!(cfg.actor_id, "chat-mcp");
    assert_eq!(cfg.target_policy.targets.len(), 1);
    assert_eq!(cfg.client_ids.len(), 1);
    assert_eq!(cfg.our_kid, "mint-sts-key-1");
    assert_eq!(cfg.sts_signing_provider, "file");
    assert_eq!(cfg.sts_signing_alg, "ML-DSA-87");
    assert!(cfg.pqc_preferred);
    assert!(!cfg.allow_non_pqc);
    assert_eq!(cfg.pqc_preferred_algs, vec!["ML-DSA-87"]);
    assert!(cfg.inbound_pqc_preferred);
    assert!(!cfg.allow_non_pqc_inbound);
    assert_eq!(cfg.inbound_assertion_algs, vec!["ML-DSA-87"]);
    assert_eq!(cfg.subject_token_signing_algs, vec!["ML-DSA-87"]);
    assert_eq!(cfg.clock_skew_leeway, 30);
    assert_eq!(cfg.dpop_clock_skew_leeway, 30);
    assert_eq!(cfg.replay_backend, ReplayBackend::Memory);
    Ok(())
}

#[test]
fn runtime_config_rejects_invalid_pqc_preferred_bool() {
    let source = runtime_config_source(&[("STS_PQC_PREFERRED", "tru")], &[]);
    let err = RuntimeConfig::from_source(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("STS_PQC_PREFERRED"));
    assert!(err.message.contains("must be true or false"));
}

#[test]
fn runtime_config_rejects_invalid_allow_non_pqc_bool() {
    let source = runtime_config_source(&[("STS_ALLOW_NON_PQC", "2")], &[]);
    let err = RuntimeConfig::from_source(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("STS_ALLOW_NON_PQC"));
    assert!(err.message.contains("must be true or false"));
}

#[test]
fn runtime_config_rejects_invalid_logical_flags() {
    let source = runtime_config_source(&[("STS_ENABLE_METRICS", "maybe")], &[]);
    let err = RuntimeConfig::from_source(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("STS_ENABLE_METRICS"));
}

#[test]
fn runtime_config_dpop_clock_skew_leeway_is_configurable() -> TestResult {
    let source = runtime_config_source(&[("DPOP_CLOCK_SKEW_LEEWAY", "5")], &[]);
    let cfg = RuntimeConfig::from_source(&source)?;
    assert_eq!(cfg.clock_skew_leeway, 30);
    assert_eq!(cfg.dpop_clock_skew_leeway, 5);
    Ok(())
}

#[test]
fn runtime_config_rejects_invalid_dpop_clock_skew_leeway() {
    let source = runtime_config_source(&[("DPOP_CLOCK_SKEW_LEEWAY", "-1")], &[]);
    let err = RuntimeConfig::from_source(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("DPOP_CLOCK_SKEW_LEEWAY"));
}

#[test]
fn runtime_config_rejects_missing_sts_signing_alg() {
    let source = runtime_config_source(&[], &["STS_SIGNING_ALG"]);
    let err = RuntimeConfig::from_source(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::MissingEnv);
    assert_eq!(err.key.as_deref(), Some("STS_SIGNING_ALG"));
}

#[test]
fn runtime_config_rejects_unsupported_sts_signing_alg() {
    for key in ["STS_SIGNING_ALG", "STS_PQC_PREFERRED_ALGS"] {
        for alg in [
            "",
            " ML-DSA-87 ",
            "HS256",
            "ML-DSA-44",
            "ML-DSA-65",
            "PQC",
            "ML-DSA-87,ML-DSA-65",
            "mldsa87",
        ] {
            let source = runtime_config_source(&[(key, alg)], &[]);
            let err = RuntimeConfig::from_source(&source).unwrap_err();
            assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
            assert_eq!(err.key.as_deref(), Some(key));
        }
    }
}

#[test]
fn target_policy_rejects_unavailable_local_signatures() {
    let policy = r#"{"api://target":{"accepted_token_signing_algs":["ML-DSA-65","RS256"]}}"#;
    let source = runtime_config_source(&[("TARGET_POLICY_JSON", policy)], &[]);
    assert_eq!(
        RuntimeConfig::from_source(&source).unwrap_err().kind,
        ConfigErrorKind::InvalidPolicy
    );
}

#[test]
fn runtime_config_rejects_missing_subject_token_signing_algs() {
    let source = runtime_config_source(&[], &["STS_SUBJECT_TOKEN_SIGNING_ALGS"]);
    let err = RuntimeConfig::from_source(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::MissingEnv);
    assert_eq!(err.key.as_deref(), Some("STS_SUBJECT_TOKEN_SIGNING_ALGS"));
}

#[test]
fn runtime_config_normalizes_subject_token_signing_alg_aliases() -> TestResult {
    let source = runtime_config_source(
        &[
            ("STS_INBOUND_PQC_PREFERRED", "true"),
            ("STS_ALLOW_NON_PQC_INBOUND", "true"),
            ("STS_SUBJECT_TOKEN_SIGNING_ALGS", "mldsa65, ML-DSA-65,rs256"),
        ],
        &[],
    );
    let cfg = RuntimeConfig::from_source(&source)?;
    assert_eq!(cfg.subject_token_signing_algs, vec!["ML-DSA-65", "RS256"]);
    Ok(())
}

#[test]
fn runtime_config_rejects_rs256_subject_tokens_without_inbound_compatibility() {
    let source = runtime_config_source(
        &[("STS_ALLOW_NON_PQC_INBOUND", "false"), ("STS_SUBJECT_TOKEN_SIGNING_ALGS", "RS256")],
        &[],
    );
    let err = RuntimeConfig::from_source(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("STS_SUBJECT_TOKEN_SIGNING_ALGS"));
}

#[test]
fn runtime_config_allows_classical_subject_tokens_with_pqc_only_assertions() -> TestResult {
    let source = runtime_config_source(
        &[
            ("STS_INBOUND_PQC_PREFERRED", "true"),
            ("STS_ALLOW_NON_PQC_INBOUND", "true"),
            ("STS_INBOUND_ASSERTION_ALGS", "ML-DSA-65"),
            ("STS_SUBJECT_TOKEN_SIGNING_ALGS", "RS256"),
        ],
        &[],
    );
    let cfg = RuntimeConfig::from_source(&source)?;
    assert!(cfg.inbound_pqc_preferred);
    assert!(cfg.allow_non_pqc_inbound);
    assert_eq!(cfg.inbound_assertion_algs, vec!["ML-DSA-65"]);
    assert_eq!(cfg.subject_token_signing_algs, vec!["RS256"]);
    Ok(())
}

#[test]
fn runtime_config_allows_explicit_classical_compatibility_override() -> TestResult {
    let source = runtime_config_source(
        &[
            ("STS_SIGNING_ALG", "RS256"),
            ("STS_PQC_PREFERRED", "false"),
            ("STS_ALLOW_NON_PQC", "true"),
            ("STS_INBOUND_PQC_PREFERRED", "false"),
            ("STS_ALLOW_NON_PQC_INBOUND", "true"),
            ("STS_INBOUND_ASSERTION_ALGS", "RS256"),
            ("STS_SUBJECT_TOKEN_SIGNING_ALGS", "RS256"),
        ],
        &[],
    );
    let cfg = RuntimeConfig::from_source(&source)?;
    assert_eq!(cfg.sts_signing_alg, "RS256");
    assert!(!cfg.pqc_preferred);
    assert!(cfg.allow_non_pqc);
    assert!(!cfg.inbound_pqc_preferred);
    assert!(cfg.allow_non_pqc_inbound);
    assert_eq!(cfg.inbound_assertion_algs, vec!["RS256"]);
    assert_eq!(cfg.subject_token_signing_algs, vec!["RS256"]);
    Ok(())
}

#[test]
fn runtime_config_pqc_preferred_defaults_to_no_non_pqc_downgrade() -> TestResult {
    let source = runtime_config_source(
        &[("STS_PQC_PREFERRED", "true"), ("STS_PQC_PREFERRED_ALGS", "ML-DSA-87")],
        &[],
    );
    let cfg = RuntimeConfig::from_source(&source)?;
    assert!(cfg.pqc_preferred);
    assert!(!cfg.allow_non_pqc);
    assert_eq!(cfg.pqc_preferred_algs, vec!["ML-DSA-87"]);
    Ok(())
}

#[test]
fn runtime_config_rejects_classical_fallback_in_pqc_profile() {
    for field in [("STS_ALLOW_NON_PQC", "true"), ("STS_SIGNING_ALG", "RS256")] {
        let source = runtime_config_source(&[("STS_PQC_PREFERRED", "true"), field], &[]);
        assert_eq!(
            RuntimeConfig::from_source(&source).unwrap_err().kind,
            ConfigErrorKind::InvalidValue
        );
    }
}

#[test]
fn runtime_config_parses_pqc_inbound_assertion_policy() -> TestResult {
    let source = runtime_config_source(
        &[
            ("STS_ALLOW_NON_PQC_INBOUND", "true"),
            ("STS_INBOUND_ASSERTION_ALGS", "ML-DSA-65,RS256,ML-DSA-65"),
            ("STS_SUBJECT_TOKEN_SIGNING_ALGS", "ML-DSA-65,RS256"),
        ],
        &[],
    );
    let cfg = RuntimeConfig::from_source(&source)?;
    assert!(cfg.inbound_pqc_preferred);
    assert!(cfg.allow_non_pqc_inbound);
    assert_eq!(cfg.inbound_assertion_algs, vec!["ML-DSA-65", "RS256"]);
    assert_eq!(cfg.subject_token_signing_algs, vec!["ML-DSA-65", "RS256"]);
    Ok(())
}

#[test]
fn runtime_config_rejects_rs256_inbound_without_explicit_compatibility() {
    let source = runtime_config_source(&[("STS_INBOUND_ASSERTION_ALGS", "RS256")], &[]);
    let err = RuntimeConfig::from_source(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("STS_INBOUND_ASSERTION_ALGS"));
    assert!(err.message.contains("STS_ALLOW_NON_PQC_INBOUND=true"));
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
        ("STS_REPLAY_DIR", "/var/lib/mint-sts/replay"),
    ]);
    let backend = parse_replay_backend(&source)?;
    assert_eq!(backend, ReplayBackend::File { dir: PathBuf::from("/var/lib/mint-sts/replay") });
    Ok(())
}

#[test]
fn replay_backend_redis_requires_url_prefix_and_timeout() {
    let source = ConfigSource::from_pairs([("STS_REPLAY_BACKEND", "redis")]);
    let err = parse_replay_backend(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::MissingEnv);
    assert_eq!(err.key.as_deref(), Some("STS_REDIS_URL"));

    let source = ConfigSource::from_pairs([
        ("STS_REPLAY_BACKEND", "redis"),
        ("STS_REDIS_URL", "redis://127.0.0.1:6379"),
        ("STS_REDIS_REQUIRE_TLS", "false"),
    ]);
    let err = parse_replay_backend(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::MissingEnv);
    assert_eq!(err.key.as_deref(), Some("STS_REDIS_KEY_PREFIX"));

    let source = ConfigSource::from_pairs([
        ("STS_REPLAY_BACKEND", "redis"),
        ("STS_REDIS_URL", "redis://127.0.0.1:6379"),
        ("STS_REDIS_REQUIRE_TLS", "false"),
        ("STS_REDIS_KEY_PREFIX", "mint-test"),
    ]);
    let err = parse_replay_backend(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::MissingEnv);
    assert_eq!(err.key.as_deref(), Some("STS_REDIS_TIMEOUT_MS"));
}

#[test]
fn replay_backend_redis_accepts_credentialed_tls_url() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("STS_REPLAY_BACKEND", "redis"),
        ("STS_REDIS_URL", "rediss://svc-user:svc-pass@redis.example:6380/0"),
        ("STS_REDIS_REQUIRE_TLS", "true"),
        ("STS_REDIS_KEY_PREFIX", "mint-prod"),
        ("STS_REDIS_TIMEOUT_MS", "500"),
    ]);
    let backend = parse_replay_backend(&source)?;
    assert_eq!(
        backend,
        ReplayBackend::Redis {
            url: "rediss://svc-user:svc-pass@redis.example:6380/0".to_string(),
            key_prefix: "mint-prod".to_string(),
            timeout_ms: 500,
            require_tls: true,
            tls: no_redis_tls()
        }
    );
    Ok(())
}

#[test]
fn replay_backend_redis_accepts_tls_ca_and_mtls_files() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("STS_REPLAY_BACKEND", "redis"),
        ("STS_REDIS_URL", "rediss://svc-user:svc-pass@redis.example:6380/0"),
        ("STS_REDIS_REQUIRE_TLS", "true"),
        ("STS_REDIS_KEY_PREFIX", "mint-prod"),
        ("STS_REDIS_TIMEOUT_MS", "500"),
        ("STS_REDIS_TLS_CA_FILE", "/run/secrets/sts/redis-ca.pem"),
        ("STS_REDIS_TLS_CLIENT_CERT_FILE", "/run/secrets/sts/redis-client.crt"),
        ("STS_REDIS_TLS_CLIENT_KEY_FILE", "/run/secrets/sts/redis-client.key"),
    ]);
    let backend = parse_replay_backend(&source)?;
    assert_eq!(
        backend,
        ReplayBackend::Redis {
            url: "rediss://svc-user:svc-pass@redis.example:6380/0".to_string(),
            key_prefix: "mint-prod".to_string(),
            timeout_ms: 500,
            require_tls: true,
            tls: RedisTlsConfig {
                ca_file: Some(PathBuf::from("/run/secrets/sts/redis-ca.pem")),
                client_cert_file: Some(PathBuf::from("/run/secrets/sts/redis-client.crt")),
                client_key_file: Some(PathBuf::from("/run/secrets/sts/redis-client.key"))
            }
        }
    );
    let rendered = format!("{backend:?}");
    assert!(rendered.contains("<configured>"));
    assert!(!rendered.contains("svc-pass"));
    assert!(!rendered.contains("redis.example"));
    assert!(!rendered.contains("/run/secrets/sts/redis-client.key"));
    Ok(())
}

#[test]
fn replay_backend_redis_rejects_partial_mtls_files() {
    let source = ConfigSource::from_pairs([
        ("STS_REPLAY_BACKEND", "redis"),
        ("STS_REDIS_URL", "rediss://redis.example:6380/0"),
        ("STS_REDIS_REQUIRE_TLS", "true"),
        ("STS_REDIS_KEY_PREFIX", "mint-prod"),
        ("STS_REDIS_TIMEOUT_MS", "500"),
        ("STS_REDIS_TLS_CLIENT_CERT_FILE", "/run/secrets/sts/redis-client.crt"),
    ]);
    let err = parse_replay_backend(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::MissingEnv);
    assert_eq!(err.key.as_deref(), Some("STS_REDIS_TLS_CLIENT_KEY_FILE"));
}

#[test]
fn replay_backend_redis_rejects_tls_material_without_tls_required() {
    let source = ConfigSource::from_pairs([
        ("STS_REPLAY_BACKEND", "redis"),
        ("STS_REDIS_URL", "redis://127.0.0.1:6379/0"),
        ("STS_REDIS_REQUIRE_TLS", "false"),
        ("STS_REDIS_KEY_PREFIX", "mint-local"),
        ("STS_REDIS_TIMEOUT_MS", "500"),
        ("STS_REDIS_TLS_CA_FILE", "/run/secrets/sts/redis-ca.pem"),
    ]);
    let err = parse_replay_backend(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("STS_REDIS_REQUIRE_TLS"));
}

#[test]
fn redis_backend_debug_redacts_url() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("STS_REPLAY_BACKEND", "redis"),
        ("STS_REDIS_URL", "rediss://svc-user:svc-pass@redis.example:6380/0"),
        ("STS_REDIS_REQUIRE_TLS", "true"),
        ("STS_REDIS_KEY_PREFIX", "mint-prod"),
        ("STS_REDIS_TIMEOUT_MS", "500"),
    ]);
    let backend = parse_replay_backend(&source)?;
    let rendered = format!("{backend:?}");
    assert!(rendered.contains("<redacted>"));
    assert!(!rendered.contains("svc-pass"));
    assert!(!rendered.contains("redis.example"));
    assert!(!rendered.contains("rediss://"));
    Ok(())
}

#[test]
fn replay_backend_redis_requires_explicit_tls_gate() {
    let source = ConfigSource::from_pairs([
        ("STS_REPLAY_BACKEND", "redis"),
        ("STS_REDIS_URL", "rediss://redis.example:6380/0"),
        ("STS_REDIS_KEY_PREFIX", "mint-prod"),
        ("STS_REDIS_TIMEOUT_MS", "500"),
    ]);
    let err = parse_replay_backend(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::MissingEnv);
    assert_eq!(err.key.as_deref(), Some("STS_REDIS_REQUIRE_TLS"));
}

#[test]
fn replay_backend_redis_requires_rediss_when_tls_required() {
    let source = ConfigSource::from_pairs([
        ("STS_REPLAY_BACKEND", "redis"),
        ("STS_REDIS_URL", "redis://svc-user:svc-pass@redis.example:6379/0"),
        ("STS_REDIS_REQUIRE_TLS", "true"),
        ("STS_REDIS_KEY_PREFIX", "mint-prod"),
        ("STS_REDIS_TIMEOUT_MS", "500"),
    ]);
    let err = parse_replay_backend(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("STS_REDIS_URL"));
    assert!(!err.message.contains("svc-pass"));
    assert!(!err.message.contains("redis.example"));
}

#[test]
fn replay_backend_redis_allows_plaintext_only_when_tls_not_required() -> TestResult {
    let source = ConfigSource::from_pairs([
        ("STS_REPLAY_BACKEND", "redis"),
        ("STS_REDIS_URL", "redis://127.0.0.1:6379/0"),
        ("STS_REDIS_REQUIRE_TLS", "false"),
        ("STS_REDIS_KEY_PREFIX", "mint-local"),
        ("STS_REDIS_TIMEOUT_MS", "500"),
    ]);
    let backend = parse_replay_backend(&source)?;
    assert_eq!(
        backend,
        ReplayBackend::Redis {
            url: "redis://127.0.0.1:6379/0".to_string(),
            key_prefix: "mint-local".to_string(),
            timeout_ms: 500,
            require_tls: false,
            tls: no_redis_tls()
        }
    );
    Ok(())
}

#[test]
fn replay_backend_redis_rejects_unsupported_url_scheme() {
    let source = ConfigSource::from_pairs([
        ("STS_REPLAY_BACKEND", "redis"),
        ("STS_REDIS_URL", "http://redis.example:6379"),
        ("STS_REDIS_REQUIRE_TLS", "true"),
        ("STS_REDIS_KEY_PREFIX", "mint-prod"),
        ("STS_REDIS_TIMEOUT_MS", "500"),
    ]);
    let err = parse_replay_backend(&source).unwrap_err();
    assert_eq!(err.kind, ConfigErrorKind::InvalidValue);
    assert_eq!(err.key.as_deref(), Some("STS_REDIS_URL"));
}

#[test]
fn runtime_config_parses_redis_shared_state_backends() -> TestResult {
    let source = runtime_config_source(
        &[
            ("STS_REPLAY_BACKEND", "redis"),
            ("STS_REVOCATION_BACKEND", "redis"),
            ("STS_REDIS_URL", "redis://127.0.0.1:6379/0"),
            ("STS_REDIS_REQUIRE_TLS", "false"),
            ("STS_REDIS_KEY_PREFIX", "mint-prod"),
            ("STS_REDIS_TIMEOUT_MS", "500"),
        ],
        &[],
    );
    let cfg = RuntimeConfig::from_source(&source)?;
    assert_eq!(
        cfg.replay_backend,
        ReplayBackend::Redis {
            url: "redis://127.0.0.1:6379/0".to_string(),
            key_prefix: "mint-prod".to_string(),
            timeout_ms: 500,
            require_tls: false,
            tls: no_redis_tls()
        }
    );
    assert_eq!(
        cfg.revocation_backend,
        RevocationBackend::Redis {
            url: "redis://127.0.0.1:6379/0".to_string(),
            key_prefix: "mint-prod".to_string(),
            timeout_ms: 500,
            require_tls: false,
            tls: no_redis_tls()
        }
    );
    Ok(())
}

#[test]
fn runtime_config_parses_replay_backend_from_full_config() -> TestResult {
    let source = runtime_config_source(
        &[("STS_REPLAY_BACKEND", "file"), ("STS_REPLAY_DIR", "/var/lib/mint-sts/replay")],
        &[],
    );
    let cfg = RuntimeConfig::from_source(&source)?;
    assert_eq!(
        cfg.replay_backend,
        ReplayBackend::File { dir: PathBuf::from("/var/lib/mint-sts/replay") }
    );
    Ok(())
}

fn minimal_source_with_sts_issuer(issuer: &str) -> ConfigSource {
    runtime_config_source(&[("OBO_STS_ISSUER", issuer)], &[])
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

#[test]
fn runtime_config_does_not_fallback_client_insecure_jwks_flag_to_actor() -> TestResult {
    let source = runtime_config_source(
        &[
            ("ALLOW_INSECURE_ACTOR_JWKS", "true"),
            ("ACTOR_JWKS_SHA256", "deadbeef"),
            ("CLIENT_JWKS_FILE", "/tmp/client-jwks.json"),
        ],
        &[],
    );
    let cfg = RuntimeConfig::from_source(&source)?;
    assert!(cfg.allow_insecure_actor_jwks);
    assert!(!cfg.allow_insecure_client_jwks);
    Ok(())
}
