use super::*;

fn test_signer() -> RsaJoseSigner {
    RsaJoseSigner::generate_for_tests("kid-1").expect("signer")
}

fn generated_private_key_der() -> Vec<u8> {
    let key_pair = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).expect("rsa key");
    AsDer::<Pkcs8V1Der>::as_der(&key_pair).expect("pkcs8 der").as_ref().to_vec()
}

fn claims() -> MintedClaims {
    MintedClaims::new(
        "https://sts.example/",
        "user@example.com",
        "api://chat-mcp",
        "chat.read",
        1,
        2,
        "jti-1",
        "chat-mcp",
    )
}

#[test]
fn default_backend_parses_as_pqc() {
    assert_eq!(
        BackendSelection::parse(""),
        BackendSelection::RequestedPqc(DEFAULT_STS_SIGNING_ALG.to_string())
    );
}

#[test]
fn explicit_classical_backend_parses_as_classical() {
    assert!(matches!(BackendSelection::parse("RS256"), BackendSelection::Classical));
    assert!(matches!(BackendSelection::parse("classical"), BackendSelection::Classical));
}

#[cfg(not(feature = "pqc-openssl-unstable"))]
#[test]
fn pqc_backend_selector_fails_closed() {
    let err = resolve_backend(&BackendSelection::parse("")).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn concrete_pqc_backend_selector_is_available_when_feature_enabled() {
    resolve_backend(&BackendSelection::parse("")).expect("default backend");
    resolve_backend(&BackendSelection::parse("ML-DSA-65")).expect("backend");
    let err = resolve_backend(&BackendSelection::parse("pqc")).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
}

#[test]
fn unknown_backend_selector_fails_closed() {
    let err = resolve_backend(&BackendSelection::parse("ed25519")).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
}

#[test]
fn selected_classical_backend_can_construct_rsa_signer() {
    let signer = RsaJoseSigner::from_private_key_der_for_backend(
        &BackendSelection::Classical,
        generated_private_key_der(),
        "kid-1",
    )
    .expect("signer");
    assert_eq!(signer.alg(), "RS256");
}

#[test]
fn selected_pqc_backend_cannot_construct_rsa_signer() {
    let err = RsaJoseSigner::from_private_key_der_for_backend(
        &BackendSelection::parse("ML-DSA-65"),
        generated_private_key_der(),
        "kid-1",
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
}

#[test]
fn private_jwk_without_crt_members_fails_closed() {
    let jwk = serde_json::json!({
        "kty": "RSA",
        "kid": "kid-1",
        "n": URL_SAFE_NO_PAD.encode(vec![0xff; 256]),
        "e": URL_SAFE_NO_PAD.encode([0x01, 0x00, 0x01]),
        "d": URL_SAFE_NO_PAD.encode(vec![0x7f; 256]),
        "p": URL_SAFE_NO_PAD.encode(vec![0x7f; 128]),
        "q": URL_SAFE_NO_PAD.encode(vec![0x7f; 128]),
    });
    let err = RsaJoseSigner::from_private_jwk(jwk.to_string(), "fallback").unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
    assert!(err.message.contains("missing CRT member"));
}

#[test]
fn rsa_signer_publishes_public_jwks() {
    let signer = test_signer();
    let jwks = signer.public_jwks();
    assert_eq!(jwks.keys.len(), 1);
    assert_eq!(jwks.keys[0].kty, "RSA");
    assert_eq!(jwks.keys[0].alg, "RS256");
    assert_eq!(jwks.keys[0].use_, "sig");
    assert_eq!(jwks.keys[0].kid, "kid-1");
}

#[test]
fn generated_private_jwk_round_trips_to_public_jwks() {
    let generated = RsaJoseSigner::generate_private_jwk().expect("generated key");
    assert!(generated.private_jwk_json.contains(r#""d""#));
    assert_eq!(generated.public_jwk.kty, "RSA");
    assert_eq!(generated.public_jwk.alg, "RS256");
    assert_eq!(generated.public_jwk.use_, "sig");

    let signer = RsaJoseSigner::from_pkcs1_pem(
        &generated.private_jwk_json,
        generated.public_jwk.kid.clone(),
    )
    .expect_err("private JWK must not be parsed as PEM");
    assert_eq!(signer.kind, JoseErrorKind::InvalidKey);

    let signer = RsaJoseSigner::from_private_jwk(
        &generated.private_jwk_json,
        generated.public_jwk.kid.clone(),
    )
    .expect("parse generated key");
    assert_eq!(signer.public_jwks().keys, vec![generated.public_jwk]);
}

#[test]
fn rsa_signer_round_trips_a_claims_payload() {
    let signer = test_signer();
    let token = signer.sign_claims(&claims()).expect("sign");
    let decoded = signer.verify_claims(&token).expect("verify");
    assert_eq!(decoded.sub, "user@example.com");
    assert_eq!(decoded.aud, "api://chat-mcp");
    assert_eq!(decoded.client_id, "chat-mcp");
    assert_eq!(decoded.scope, "chat.read");
}

#[test]
fn external_rs256_signer_round_trips_with_mock_provider() {
    let generated = RsaJoseSigner::generate_private_jwk().expect("generated key");
    let provider = Arc::new(
        MockExternalRs256Provider::from_private_jwk_for_backend(
            &BackendSelection::Classical,
            &generated.private_jwk_json,
        )
        .expect("provider"),
    );
    let signer = ExternalRs256JoseSigner::new(
        generated.public_jwk.kid.clone(),
        generated.public_jwk,
        provider,
    )
    .expect("external signer");

    let token = signer.sign_claims(&claims()).expect("sign");
    let decoded = signer.verify_claims(&token).expect("verify");
    assert_eq!(decoded.sub, "user@example.com");
    assert_eq!(decoded.aud, "api://chat-mcp");
    let jwks_json = serde_json::to_value(signer.public_jwks()).expect("jwks");
    assert!(jwks_json["keys"][0].get("d").is_none());
    assert!(jwks_json["keys"][0].get("p").is_none());
    assert!(jwks_json["keys"][0].get("q").is_none());
}

#[test]
fn external_rs256_signer_rejects_public_kid_mismatch() {
    let generated = RsaJoseSigner::generate_private_jwk().expect("generated key");
    let provider = Arc::new(
        MockExternalRs256Provider::from_private_jwk_for_backend(
            &BackendSelection::Classical,
            &generated.private_jwk_json,
        )
        .expect("provider"),
    );
    let err =
        ExternalRs256JoseSigner::new("wrong-kid", generated.public_jwk, provider).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
    assert!(err.message.contains("kid"));
}

#[test]
fn external_rs256_provider_failure_fails_closed() {
    #[derive(Debug)]
    struct FailingProvider;

    impl ExternalRs256SignerProvider for FailingProvider {
        fn sign_rs256(&self, _signing_input: &[u8]) -> Result<Vec<u8>, JoseError> {
            Err(JoseError::new(JoseErrorKind::InvalidKey, "provider refused signing"))
        }
    }

    let public_jwk = RsaJoseSigner::generate_private_jwk().expect("generated key").public_jwk;
    let signer =
        ExternalRs256JoseSigner::new(public_jwk.kid.clone(), public_jwk, Arc::new(FailingProvider))
            .expect("external signer");
    let err = signer.sign_claims(&claims()).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
    assert!(err.message.contains("provider"));
}

#[test]
fn mock_external_provider_honors_backend_selection() {
    let generated = RsaJoseSigner::generate_private_jwk().expect("generated key");
    let err = MockExternalRs256Provider::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-65"),
        generated.private_jwk_json,
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
}

#[test]
fn rsa_signer_emits_three_segment_jws() {
    let signer = test_signer();
    let token = signer.sign_claims(&claims()).expect("sign");
    assert_eq!(token.split('.').count(), 3);
}

#[test]
fn rsa_signer_header_alg_stays_rs256() {
    let signer = test_signer();
    let token = signer.sign_claims(&claims()).expect("sign");
    let header_b64 = token.split('.').next().unwrap();
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64.as_bytes()).unwrap()).unwrap();
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["kid"], "kid-1");
    assert_eq!(header["typ"], "at+jwt");
}

#[test]
fn generic_json_signer_keeps_jwt_typ_for_assertions() {
    let signer = test_signer();
    let token = signer.sign_json_claims(&claims()).expect("sign");
    let header_b64 = token.split('.').next().unwrap();
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64.as_bytes()).unwrap()).unwrap();
    assert_eq!(header["typ"], "JWT");
}

#[test]
fn jwks_verifier_round_trips_the_signed_claims() {
    let signer = test_signer();
    let token = signer.sign_claims(&claims()).expect("sign");
    let decoded: MintedClaims =
        verify_claims_against_jwks(&token, &signer.public_jwks()).expect("verify");
    assert_eq!(decoded.sub, "user@example.com");
    assert_eq!(decoded.aud, "api://chat-mcp");
}

#[test]
fn jwks_verifier_returns_selected_kid_with_claims() {
    let signer = test_signer();
    let token = signer.sign_claims(&claims()).expect("sign");
    let verified: VerifiedJws<MintedClaims> =
        verify_claims_against_jwks_with_header(&token, &signer.public_jwks()).expect("verify");
    assert_eq!(verified.alg, "RS256");
    assert_eq!(verified.kid, "kid-1");
    assert_eq!(verified.claims.sub, "user@example.com");
}

#[test]
fn pqc_jws_algorithm_detection_is_explicit() {
    assert!(is_pqc_jws_alg("ML-DSA-44"));
    assert!(is_pqc_jws_alg("ML-DSA-65"));
    assert!(is_pqc_jws_alg("ML-DSA-87"));
    assert!(!is_pqc_jws_alg("RS256"));
    assert!(!is_pqc_jws_alg("ml-dsa-65"));
}

#[cfg(feature = "pqc-openssl-unstable")]
fn mldsa_private_jwk(seed: [u8; 32], kid: &str) -> String {
    mldsa_private_jwk_for_alg(MlDsaAlgorithm::MlDsa65, seed, kid)
}

#[cfg(feature = "pqc-openssl-unstable")]
fn mldsa_private_jwk_for_alg(algorithm: MlDsaAlgorithm, seed: [u8; 32], kid: &str) -> String {
    let signer = MlDsaJoseSigner::from_seed_for_tests(algorithm, seed, kid).unwrap();
    let public = signer.public_jwks().keys[0].pub_.clone().expect("public key");
    serde_json::json!({
        "kty": "AKP",
        "kid": kid,
        "use": "sig",
        "alg": algorithm.jose_alg(),
        "pub": public,
        "priv": URL_SAFE_NO_PAD.encode(seed),
    })
    .to_string()
}

#[cfg(feature = "pqc-openssl-unstable")]
fn rewrite_header_alg(token: &str, alg: &str) -> String {
    let (header, payload, signature) = parse_compact_jws(token).expect("compact");
    let mut header_json: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header.as_bytes()).expect("header"))
            .expect("header json");
    header_json["alg"] = serde_json::Value::String(alg.to_string());
    format!(
        "{}.{payload}.{signature}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header_json).expect("header encode"))
    )
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_signer_round_trips_all_modeled_algorithms() {
    for (algorithm, seed) in [
        (MlDsaAlgorithm::MlDsa44, [44_u8; 32]),
        (MlDsaAlgorithm::MlDsa65, [65_u8; 32]),
        (MlDsaAlgorithm::MlDsa87, [87_u8; 32]),
    ] {
        let signer = MlDsaJoseSigner::from_seed_for_tests(algorithm, seed, algorithm.jose_alg())
            .expect("mldsa signer");
        let token = signer.sign_claims(&claims()).expect("sign");
        let verified: VerifiedJws<MintedClaims> =
            verify_claims_against_jwks_with_header(&token, &signer.public_jwks()).expect("verify");
        assert_eq!(verified.alg, algorithm.jose_alg());
        assert_eq!(verified.claims.sub, "user@example.com");
    }
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_signer_publishes_akp_and_round_trips_claims() {
    let private_jwk = mldsa_private_jwk([9_u8; 32], "ml-kid");
    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-65"),
        &private_jwk,
        "fallback",
    )
    .expect("mldsa signer");

    let token = signer.sign_claims(&claims()).expect("sign");
    let header_b64 = token.split('.').next().unwrap();
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64.as_bytes()).unwrap()).unwrap();
    assert_eq!(header["alg"], "ML-DSA-65");
    assert_eq!(header["kid"], "ml-kid");
    assert_eq!(header["typ"], "at+jwt");

    let jwks = signer.public_jwks();
    let public = &jwks.keys[0];
    assert_eq!(public.kty, "AKP");
    assert_eq!(public.alg, "ML-DSA-65");
    assert_eq!(public.pub_.as_ref().map(|value| !value.is_empty()), Some(true));
    assert!(public.n.is_none());
    assert!(public.e.is_none());
    let public_json = serde_json::to_value(&jwks).expect("jwks json");
    assert!(public_json["keys"][0].get("priv").is_none());

    let decoded: MintedClaims = verify_claims_against_jwks(&token, &jwks).expect("verify");
    assert_eq!(decoded.sub, "user@example.com");
    assert_eq!(decoded.aud, "api://chat-mcp");
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn generated_mldsa_private_jwk_round_trips_to_public_jwks() {
    let generated =
        MlDsaJoseSigner::generate_private_jwk(MlDsaAlgorithm::MlDsa65, Some("generated-ml"))
            .expect("generated mldsa");
    assert!(generated.private_jwk_json.contains(r#""priv""#));
    assert_eq!(generated.public_jwk.kty, "AKP");
    assert_eq!(generated.public_jwk.alg, "ML-DSA-65");
    assert_eq!(generated.public_jwk.use_, "sig");
    assert_eq!(generated.public_jwk.kid, "generated-ml");

    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-65"),
        &generated.private_jwk_json,
        "",
    )
    .expect("parse generated mldsa");
    let jwks_json = serde_json::to_value(signer.public_jwks()).expect("jwks json");
    assert!(jwks_json["keys"][0].get("pub").is_some());
    assert!(jwks_json["keys"][0].get("priv").is_none());
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn external_mldsa_signer_round_trips_with_mock_provider() {
    let generated =
        MlDsaJoseSigner::generate_private_jwk(MlDsaAlgorithm::MlDsa65, Some("external-ml"))
            .expect("generated mldsa");
    let (provider, public_jwk) = MockExternalMlDsaProvider::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-65"),
        &generated.private_jwk_json,
    )
    .expect("provider");
    let signer = ExternalMlDsaJoseSigner::new("external-ml", public_jwk, Arc::new(provider))
        .expect("external mldsa signer");

    let token = signer.sign_claims(&claims()).expect("sign");
    let decoded = signer.verify_claims(&token).expect("verify");
    assert_eq!(decoded.sub, "user@example.com");
    let jwks_json = serde_json::to_value(signer.public_jwks()).expect("jwks");
    assert!(jwks_json["keys"][0].get("priv").is_none());
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn external_mldsa_provider_failure_fails_closed() {
    #[derive(Debug)]
    struct FailingProvider;

    impl ExternalMlDsaSignerProvider for FailingProvider {
        fn algorithm(&self) -> MlDsaAlgorithm {
            MlDsaAlgorithm::MlDsa65
        }

        fn sign_mldsa(&self, _signing_input: &[u8]) -> Result<Vec<u8>, JoseError> {
            Err(JoseError::new(JoseErrorKind::InvalidKey, "provider unavailable"))
        }
    }

    let generated =
        MlDsaJoseSigner::generate_private_jwk(MlDsaAlgorithm::MlDsa65, Some("external-fail"))
            .expect("generated mldsa");
    let signer = ExternalMlDsaJoseSigner::new(
        "external-fail",
        generated.public_jwk,
        Arc::new(FailingProvider),
    )
    .expect("external mldsa signer");
    let err = signer.sign_claims(&claims()).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
    assert!(err.message.contains("provider"));
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mock_external_mldsa_provider_honors_backend_selection() {
    let generated =
        MlDsaJoseSigner::generate_private_jwk(MlDsaAlgorithm::MlDsa65, Some("external-ml"))
            .expect("generated mldsa");
    let err = MockExternalMlDsaProvider::from_private_jwk_for_backend(
        &BackendSelection::Classical,
        &generated.private_jwk_json,
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_private_jwk_rejects_missing_or_short_private_seed() {
    let private_jwk = mldsa_private_jwk([14_u8; 32], "ml-kid");
    let mut missing_priv: serde_json::Value = serde_json::from_str(&private_jwk).unwrap();
    missing_priv.as_object_mut().unwrap().remove("priv");
    let err = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-65"),
        missing_priv.to_string(),
        "fallback",
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);

    let mut short_priv: serde_json::Value = serde_json::from_str(&private_jwk).unwrap();
    short_priv["priv"] = serde_json::Value::String(URL_SAFE_NO_PAD.encode([1_u8; 16]));
    let err = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-65"),
        short_priv.to_string(),
        "fallback",
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_private_jwk_rejects_selected_algorithm_mismatch() {
    let private_jwk = mldsa_private_jwk_for_alg(MlDsaAlgorithm::MlDsa65, [15_u8; 32], "ml-kid");
    let err = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-44"),
        private_jwk,
        "fallback",
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_verifier_rejects_tampered_algorithm_header() {
    let private_jwk = mldsa_private_jwk([10_u8; 32], "ml-kid");
    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-65"),
        &private_jwk,
        "fallback",
    )
    .expect("mldsa signer");
    let token = signer.sign_claims(&claims()).expect("sign");
    let tampered = rewrite_header_alg(&token, "ML-DSA-44");

    let err =
        verify_claims_against_jwks::<MintedClaims>(&tampered, &signer.public_jwks()).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::VerificationFailed);
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_verifier_respects_context_algorithm_allowlist() {
    let private_jwk = mldsa_private_jwk([13_u8; 32], "ml-kid");
    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-65"),
        &private_jwk,
        "fallback",
    )
    .expect("mldsa signer");
    let token = signer.sign_claims(&claims()).expect("sign");

    let verified: VerifiedJws<MintedClaims> =
        verify_claims_against_jwks_with_header(&token, &signer.public_jwks()).expect("verify");
    assert_eq!(verified.alg, "ML-DSA-65");

    let err = verify_claims_against_jwks_with_allowed_algs::<MintedClaims>(
        &token,
        &signer.public_jwks(),
        &["RS256"],
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_verifier_rejects_tampered_payload_and_signature_lengths() {
    let private_jwk = mldsa_private_jwk([16_u8; 32], "ml-kid");
    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-65"),
        &private_jwk,
        "fallback",
    )
    .expect("mldsa signer");
    let token = signer.sign_claims(&claims()).expect("sign");
    let (header, payload, signature) = parse_compact_jws(&token).expect("compact");
    let mut tampered_payload: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload.as_bytes()).unwrap())
            .expect("payload");
    tampered_payload["scope"] = serde_json::Value::String("admin".to_string());
    let tampered_payload = format!(
        "{header}.{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&tampered_payload).expect("payload")),
        signature
    );
    let err = verify_claims_against_jwks::<MintedClaims>(&tampered_payload, &signer.public_jwks())
        .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::VerificationFailed);

    let mut signature_bytes = URL_SAFE_NO_PAD.decode(signature.as_bytes()).expect("signature");
    signature_bytes.pop();
    let truncated_signature =
        format!("{header}.{payload}.{}", URL_SAFE_NO_PAD.encode(signature_bytes));
    let err =
        verify_claims_against_jwks::<MintedClaims>(&truncated_signature, &signer.public_jwks())
            .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::VerificationFailed);
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_private_jwk_rejects_mismatched_public_key() {
    let good_private = mldsa_private_jwk([11_u8; 32], "ml-kid");
    let wrong_public =
        MlDsaJoseSigner::from_seed_for_tests(MlDsaAlgorithm::MlDsa65, [12_u8; 32], "wrong")
            .unwrap()
            .public_jwks()
            .keys[0]
            .pub_
            .clone()
            .unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&good_private).unwrap();
    value["pub"] = serde_json::Value::String(wrong_public);

    let err = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-65"),
        value.to_string(),
        "fallback",
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
}

#[test]
fn public_jwk_rejects_non_signature_use() {
    let mut jwk = test_signer().public_jwks().keys[0].clone();
    jwk.use_ = "enc".to_string();
    let err = validate_public_jwk(&jwk).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
}

#[test]
fn akp_public_jwk_rejects_missing_pub_and_rsa_components() {
    let missing_pub = PublicJwk {
        kty: "AKP".to_string(),
        kid: "ml-kid".to_string(),
        use_: "sig".to_string(),
        alg: "ML-DSA-65".to_string(),
        n: None,
        e: None,
        pub_: None,
    };
    let err = akp_public_key_from_jwk(&missing_pub).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);

    let with_rsa_components = PublicJwk {
        n: Some(URL_SAFE_NO_PAD.encode([1_u8; 256])),
        e: Some(URL_SAFE_NO_PAD.encode([0x01, 0x00, 0x01])),
        pub_: Some(URL_SAFE_NO_PAD.encode([0_u8; 1952])),
        ..missing_pub
    };
    let err = akp_public_key_from_jwk(&with_rsa_components).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
}

#[test]
fn akp_public_jwk_rejects_wrong_public_key_size() {
    let jwk = PublicJwk {
        kty: "AKP".to_string(),
        kid: "ml-kid".to_string(),
        use_: "sig".to_string(),
        alg: "ML-DSA-65".to_string(),
        n: None,
        e: None,
        pub_: Some(URL_SAFE_NO_PAD.encode([0_u8; 32])),
    };
    let err = akp_public_key_from_jwk(&jwk).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
}

#[cfg(not(feature = "pqc-openssl-unstable"))]
#[test]
fn default_build_rejects_mldsa_compact_jws_and_akp_jwks() {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ML-DSA-65","kid":"ml-kid","typ":"at+jwt"}"#);
    let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"user@example.com"}"#);
    let token = format!("{header}.{payload}.{}", URL_SAFE_NO_PAD.encode([0_u8; 3309]));
    let jwks = JwksDocument::new(vec![PublicJwk {
        kty: "AKP".to_string(),
        kid: "ml-kid".to_string(),
        use_: "sig".to_string(),
        alg: "ML-DSA-65".to_string(),
        n: None,
        e: None,
        pub_: Some(URL_SAFE_NO_PAD.encode([0_u8; 1952])),
    }]);
    let err = verify_claims_against_jwks::<MintedClaims>(&token, &jwks).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
}
