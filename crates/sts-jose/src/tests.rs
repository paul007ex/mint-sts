use super::*;

use std::sync::Arc;

use aws_lc_rs::{
    encoding::{AsDer, Pkcs8V1Der},
    signature::RsaKeyPair,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sts_core::MintedClaims;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn test_signer() -> TestResult<RsaJoseSigner> {
    Ok(RsaJoseSigner::generate_for_tests("kid-1")?)
}

fn generated_private_key_der() -> TestResult<Vec<u8>> {
    let key_pair = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)?;
    Ok(AsDer::<Pkcs8V1Der>::as_der(&key_pair)?.as_ref().to_vec())
}

fn decode_compact_header(token: &str) -> TestResult<serde_json::Value> {
    let header_b64 = token.split('.').next().ok_or_else(|| {
        std::io::Error::other("compact JWS is missing a protected header segment")
    })?;
    let header = URL_SAFE_NO_PAD.decode(header_b64.as_bytes())?;
    Ok(serde_json::from_slice(&header)?)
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
fn explicit_classical_backend_parses_as_classical() -> TestResult {
    let classical = BackendSelection::parse("RS256");
    assert_eq!(classical, BackendSelection::Classical);
    resolve_backend(&classical)?;
    Ok(())
}

#[test]
fn pqc_backend_requires_the_feature_and_the_local_profile() {
    assert_eq!(DEFAULT_STS_SIGNING_ALG, "ML-DSA-87");
    let selection = BackendSelection::parse(DEFAULT_STS_SIGNING_ALG);
    assert_eq!(selection, BackendSelection::RequestedPqc("ML-DSA-87".to_string()));
    assert_eq!(resolve_backend(&selection).is_ok(), cfg!(feature = "pqc-openssl-unstable"));
}

#[test]
fn lower_parameter_sets_and_noncanonical_backend_selectors_fail_closed() {
    for requested in [
        "ML-DSA-44",
        "ML-DSA-65",
        "mldsa87",
        "ml-dsa-87",
        "ML-DSA-87 ",
        "pqc",
        "ed25519",
        "classical",
        "rs256",
        " RS256",
        "",
        " ",
    ] {
        let err = resolve_backend(&BackendSelection::parse(requested)).unwrap_err();
        assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm, "{requested:?}");
    }
}

#[test]
fn selected_classical_backend_can_construct_rsa_signer() -> TestResult {
    let signer = RsaJoseSigner::from_private_key_der_for_backend(
        &BackendSelection::Classical,
        generated_private_key_der()?,
        "kid-1",
    )?;
    assert_eq!(signer.alg(), "RS256");
    Ok(())
}

#[test]
fn selected_pqc_backend_cannot_construct_rsa_signer() -> TestResult {
    let err = RsaJoseSigner::from_private_key_der_for_backend(
        &BackendSelection::parse("ML-DSA-87"),
        generated_private_key_der()?,
        "kid-1",
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
    Ok(())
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
fn rsa_signer_publishes_public_jwks() -> TestResult {
    let signer = test_signer()?;
    let jwks = signer.public_jwks();
    assert_eq!(jwks.keys.len(), 1);
    assert_eq!(jwks.keys[0].kty, "RSA");
    assert_eq!(jwks.keys[0].alg, "RS256");
    assert_eq!(jwks.keys[0].use_, "sig");
    assert_eq!(jwks.keys[0].kid, "kid-1");
    Ok(())
}

#[test]
fn generated_private_jwk_round_trips_to_public_jwks() -> TestResult {
    let generated = RsaJoseSigner::generate_private_jwk()?;
    assert!(generated.private_jwk_json.contains(r#""d""#));
    assert_eq!(generated.public_jwk.kty, "RSA");
    assert_eq!(generated.public_jwk.alg, "RS256");
    assert_eq!(generated.public_jwk.use_, "sig");

    let err = RsaJoseSigner::from_pkcs1_pem(
        &generated.private_jwk_json,
        generated.public_jwk.kid.clone(),
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);

    let signer = RsaJoseSigner::from_private_jwk(
        &generated.private_jwk_json,
        generated.public_jwk.kid.clone(),
    )?;
    assert_eq!(signer.public_jwks().keys, vec![generated.public_jwk]);
    Ok(())
}

#[test]
fn rsa_signer_round_trips_a_claims_payload() -> TestResult {
    let signer = test_signer()?;
    let token = signer.sign_claims(&claims())?;
    let decoded = signer.verify_claims(&token)?;
    assert_eq!(decoded.sub, "user@example.com");
    assert_eq!(decoded.aud, "api://chat-mcp");
    assert_eq!(decoded.client_id, "chat-mcp");
    assert_eq!(decoded.scope, "chat.read");
    Ok(())
}

#[test]
fn external_rs256_signer_round_trips_with_fixture_provider() -> TestResult {
    let generated = RsaJoseSigner::generate_private_jwk()?;
    let provider = Arc::new(FixtureExternalRs256Provider::from_private_jwk_for_backend(
        &BackendSelection::Classical,
        &generated.private_jwk_json,
    )?);
    let signer = ExternalRs256JoseSigner::new(
        generated.public_jwk.kid.clone(),
        generated.public_jwk,
        provider,
    )?;

    let token = signer.sign_claims(&claims())?;
    let decoded = signer.verify_claims(&token)?;
    assert_eq!(decoded.sub, "user@example.com");
    assert_eq!(decoded.aud, "api://chat-mcp");
    let jwks_json = serde_json::to_value(signer.public_jwks())?;
    assert!(jwks_json["keys"][0].get("d").is_none());
    assert!(jwks_json["keys"][0].get("p").is_none());
    assert!(jwks_json["keys"][0].get("q").is_none());
    Ok(())
}

#[test]
fn external_rs256_signer_rejects_public_kid_mismatch() -> TestResult {
    let generated = RsaJoseSigner::generate_private_jwk()?;
    let provider = Arc::new(FixtureExternalRs256Provider::from_private_jwk_for_backend(
        &BackendSelection::Classical,
        &generated.private_jwk_json,
    )?);
    let err =
        ExternalRs256JoseSigner::new("wrong-kid", generated.public_jwk, provider).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
    assert!(err.message.contains("kid"));
    Ok(())
}

#[test]
fn external_rs256_provider_failure_fails_closed() -> TestResult {
    #[derive(Debug)]
    struct FailingProvider;

    impl ExternalRs256SignerProvider for FailingProvider {
        fn sign_rs256(&self, _signing_input: &[u8]) -> Result<Vec<u8>, JoseError> {
            Err(JoseError::new(JoseErrorKind::InvalidKey, "provider refused signing"))
        }
    }

    let public_jwk = RsaJoseSigner::generate_private_jwk()?.public_jwk;
    let signer = ExternalRs256JoseSigner::new(
        public_jwk.kid.clone(),
        public_jwk,
        Arc::new(FailingProvider),
    )?;
    let err = signer.sign_claims(&claims()).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
    assert!(err.message.contains("provider"));
    Ok(())
}

#[test]
fn fixture_external_provider_honors_backend_selection() -> TestResult {
    let generated = RsaJoseSigner::generate_private_jwk()?;
    let err = FixtureExternalRs256Provider::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-87"),
        generated.private_jwk_json,
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
    Ok(())
}

#[test]
fn rsa_signer_emits_three_segment_jws() -> TestResult {
    let signer = test_signer()?;
    let token = signer.sign_claims(&claims())?;
    assert_eq!(token.split('.').count(), 3);
    Ok(())
}

#[test]
fn rsa_signer_header_alg_stays_rs256() -> TestResult {
    let signer = test_signer()?;
    let token = signer.sign_claims(&claims())?;
    let header = decode_compact_header(&token)?;
    assert_eq!(header["alg"], "RS256");
    assert_eq!(header["kid"], "kid-1");
    assert_eq!(header["typ"], "at+jwt");
    Ok(())
}

#[test]
fn generic_json_signer_keeps_jwt_typ_for_assertions() -> TestResult {
    let signer = test_signer()?;
    let token = signer.sign_json_claims(&claims())?;
    let header = decode_compact_header(&token)?;
    assert_eq!(header["typ"], "JWT");
    Ok(())
}

#[test]
fn jwks_verifier_round_trips_the_signed_claims() -> TestResult {
    let signer = test_signer()?;
    let token = signer.sign_claims(&claims())?;
    let decoded: MintedClaims = verify_claims_against_jwks(&token, &signer.public_jwks())?;
    assert_eq!(decoded.sub, "user@example.com");
    assert_eq!(decoded.aud, "api://chat-mcp");
    Ok(())
}

#[test]
fn jwks_verifier_returns_selected_kid_with_claims() -> TestResult {
    let signer = test_signer()?;
    let token = signer.sign_claims(&claims())?;
    let verified: VerifiedJws<MintedClaims> =
        verify_claims_against_jwks_with_header(&token, &signer.public_jwks())?;
    assert_eq!(verified.alg, "RS256");
    assert_eq!(verified.kid, "kid-1");
    assert_eq!(verified.claims.sub, "user@example.com");
    Ok(())
}

#[test]
fn jwks_verifier_rejects_duplicate_kid_before_signature_selection() -> TestResult {
    let legitimate = test_signer()?;
    let duplicate = RsaJoseSigner::generate_for_tests("kid-1")?;
    let token = duplicate.sign_claims(&claims())?;
    let jwks = JwksDocument::new(vec![
        duplicate.public_jwks().keys[0].clone(),
        legitimate.public_jwks().keys[0].clone(),
    ]);

    let err = verify_claims_against_jwks::<MintedClaims>(&token, &jwks).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::VerificationFailed);
    assert!(err.message.contains("multiple JWKs found for kid kid-1"));
    Ok(())
}

#[test]
fn signature_only_verifier_ignores_expiration() -> TestResult {
    let signer = test_signer()?;
    let mut minted = claims();
    minted.exp = 0;
    let token = signer.sign_claims(&minted)?;
    let decoded =
        verify_signature_only_claims_against_jwks::<MintedClaims>(&token, &signer.public_jwks())?;
    assert_eq!(decoded.exp, 0);
    assert_eq!(decoded.sub, "user@example.com");
    Ok(())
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
fn mldsa_private_jwk(seed: [u8; 32], kid: &str) -> TestResult<String> {
    mldsa_private_jwk_for_alg(MlDsaAlgorithm::MlDsa87, seed, kid)
}

#[cfg(feature = "pqc-openssl-unstable")]
fn mldsa_private_jwk_for_alg(
    algorithm: MlDsaAlgorithm,
    seed: [u8; 32],
    kid: &str,
) -> TestResult<String> {
    // Build independent issuer fixtures, including keys outside the local signing profile.
    let key = openssl::pkey::PKey::private_key_from_seed(None, algorithm.key_type(), None, &seed)?;
    let public = URL_SAFE_NO_PAD.encode(key.raw_public_key()?);
    Ok(serde_json::json!({
        "kty": "AKP",
        "kid": kid,
        "use": "sig",
        "alg": algorithm.jose_alg(),
        "pub": public,
        "priv": URL_SAFE_NO_PAD.encode(seed),
    })
    .to_string())
}

#[cfg(feature = "pqc-openssl-unstable")]
fn rewrite_header_alg(token: &str, alg: &str) -> TestResult<String> {
    let (header, payload, signature) = parse_compact_jws(token)?;
    let mut header_json: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header.as_bytes())?)?;
    header_json["alg"] = serde_json::Value::String(alg.to_string());
    Ok(format!(
        "{}.{payload}.{signature}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header_json)?)
    ))
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn verifier_accepts_all_standard_mldsa_algorithms_for_external_issuers() -> TestResult {
    for algorithm in [MlDsaAlgorithm::MlDsa44, MlDsaAlgorithm::MlDsa65, MlDsaAlgorithm::MlDsa87] {
        let seed = [7_u8; 32];
        let key =
            openssl::pkey::PKey::private_key_from_seed(None, algorithm.key_type(), None, &seed)?;
        let alg = algorithm.jose_alg();
        let header = serde_json::json!({ "alg": alg, "kid": "external", "typ": "at+jwt" });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims())?)
        );
        let mut signer = openssl::sign::Signer::new_without_digest(&key)?;
        let signature = signer.sign_oneshot_to_vec(input.as_bytes())?;
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature));
        let jwks = JwksDocument::new(vec![PublicJwk {
            kty: "AKP".to_string(),
            kid: "external".to_string(),
            use_: "sig".to_string(),
            alg: alg.to_string(),
            n: None,
            e: None,
            pub_: Some(URL_SAFE_NO_PAD.encode(key.raw_public_key()?)),
        }]);
        let verified: VerifiedJws<MintedClaims> =
            verify_claims_against_jwks_with_allowed_algs(&token, &jwks, &[alg])?;
        assert_eq!(verified.alg, alg);
        assert_eq!(verified.claims.sub, "user@example.com");
        let err =
            verify_claims_against_jwks_with_allowed_algs::<MintedClaims>(&token, &jwks, &["RS256"])
                .unwrap_err();
        assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
    }
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_signer_publishes_akp_and_round_trips_claims() -> TestResult {
    let private_jwk = mldsa_private_jwk([9_u8; 32], "ml-kid")?;
    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-87"),
        &private_jwk,
        "fallback",
    )?;

    let token = signer.sign_claims(&claims())?;
    let header = decode_compact_header(&token)?;
    assert_eq!(header["alg"], "ML-DSA-87");
    assert_eq!(header["kid"], "ml-kid");
    assert_eq!(header["typ"], "at+jwt");

    let jwks = signer.public_jwks();
    let public = &jwks.keys[0];
    assert_eq!(public.kty, "AKP");
    assert_eq!(public.alg, "ML-DSA-87");
    assert_eq!(akp_public_key_from_jwk(public)?.public_key.len(), 2592);
    assert!(public.n.is_none());
    assert!(public.e.is_none());
    let public_json = serde_json::to_value(&jwks)?;
    assert!(public_json["keys"][0].get("priv").is_none());

    let decoded: MintedClaims = verify_claims_against_jwks(&token, &jwks)?;
    assert_eq!(decoded.sub, "user@example.com");
    assert_eq!(decoded.aud, "api://chat-mcp");
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn generated_mldsa_private_jwk_round_trips_to_public_jwks() -> TestResult {
    let generated =
        MlDsaJoseSigner::generate_private_jwk(MlDsaAlgorithm::MlDsa87, Some("generated-ml"))?;
    assert!(generated.private_jwk_json.contains(r#""priv""#));
    assert_eq!(generated.public_jwk.kty, "AKP");
    assert_eq!(generated.public_jwk.alg, "ML-DSA-87");
    assert_eq!(generated.public_jwk.use_, "sig");
    assert_eq!(generated.public_jwk.kid, "generated-ml");

    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-87"),
        &generated.private_jwk_json,
        "",
    )?;
    let jwks_json = serde_json::to_value(signer.public_jwks())?;
    assert!(jwks_json["keys"][0].get("pub").is_some());
    assert!(jwks_json["keys"][0].get("priv").is_none());
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn external_mldsa_signer_round_trips_with_fixture_provider() -> TestResult {
    let generated =
        MlDsaJoseSigner::generate_private_jwk(MlDsaAlgorithm::MlDsa87, Some("external-ml"))?;
    let (provider, public_jwk) = FixtureExternalMlDsaProvider::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-87"),
        &generated.private_jwk_json,
    )?;
    let signer = ExternalMlDsaJoseSigner::new("external-ml", public_jwk, Arc::new(provider))?;

    let token = signer.sign_claims(&claims())?;
    let decoded = signer.verify_claims(&token)?;
    assert_eq!(decoded.sub, "user@example.com");
    let jwks_json = serde_json::to_value(signer.public_jwks())?;
    assert!(jwks_json["keys"][0].get("priv").is_none());
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn external_mldsa_provider_failure_fails_closed() -> TestResult {
    #[derive(Debug)]
    struct FailingProvider;

    impl ExternalMlDsaSignerProvider for FailingProvider {
        fn algorithm(&self) -> MlDsaAlgorithm {
            MlDsaAlgorithm::MlDsa87
        }

        fn sign_mldsa(&self, _signing_input: &[u8]) -> Result<Vec<u8>, JoseError> {
            Err(JoseError::new(JoseErrorKind::InvalidKey, "provider unavailable"))
        }
    }

    let generated =
        MlDsaJoseSigner::generate_private_jwk(MlDsaAlgorithm::MlDsa87, Some("external-fail"))?;
    let signer = ExternalMlDsaJoseSigner::new(
        "external-fail",
        generated.public_jwk,
        Arc::new(FailingProvider),
    )?;
    let err = signer.sign_claims(&claims()).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
    assert!(err.message.contains("provider"));
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn fixture_external_mldsa_provider_honors_backend_selection() -> TestResult {
    let generated =
        MlDsaJoseSigner::generate_private_jwk(MlDsaAlgorithm::MlDsa87, Some("external-ml"))?;
    let err = FixtureExternalMlDsaProvider::from_private_jwk_for_backend(
        &BackendSelection::Classical,
        &generated.private_jwk_json,
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_private_jwk_rejects_missing_or_short_private_seed() -> TestResult {
    let private_jwk = mldsa_private_jwk([14_u8; 32], "ml-kid")?;
    let mut missing_priv_value: serde_json::Value = serde_json::from_str(&private_jwk)?;
    let missing_priv = missing_priv_value
        .as_object_mut()
        .ok_or_else(|| std::io::Error::other("expected object"))?;
    missing_priv.remove("priv");
    let err = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-87"),
        missing_priv_value.to_string(),
        "fallback",
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);

    let mut short_priv: serde_json::Value = serde_json::from_str(&private_jwk)?;
    short_priv["priv"] = serde_json::Value::String(URL_SAFE_NO_PAD.encode([1_u8; 16]));
    let err = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-87"),
        short_priv.to_string(),
        "fallback",
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn local_mldsa_signing_rejects_lower_parameter_sets_at_every_entry_point() -> TestResult {
    struct Provider(MlDsaAlgorithm);

    impl ExternalMlDsaSignerProvider for Provider {
        fn algorithm(&self) -> MlDsaAlgorithm {
            self.0
        }

        fn sign_mldsa(&self, _input: &[u8]) -> Result<Vec<u8>, JoseError> {
            Err(JoseError::new(JoseErrorKind::InvalidKey, "unexpected signing call"))
        }
    }

    for algorithm in [MlDsaAlgorithm::MlDsa44, MlDsaAlgorithm::MlDsa65] {
        let seed = [15_u8; 32];
        let private_jwk = mldsa_private_jwk_for_alg(algorithm, seed, "ml-kid")?;
        let err = MlDsaJoseSigner::from_private_jwk_for_backend(
            &BackendSelection::parse(DEFAULT_STS_SIGNING_ALG),
            &private_jwk,
            "fallback",
        )
        .unwrap_err();
        assert_eq!(err.kind, JoseErrorKind::InvalidKey);
        let err = MlDsaJoseSigner::from_private_jwk_for_backend(
            &BackendSelection::parse(algorithm.jose_alg()),
            &private_jwk,
            "fallback",
        )
        .unwrap_err();
        assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
        let err = MlDsaJoseSigner::from_seed_for_tests(algorithm, seed, "ml-kid").unwrap_err();
        assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
        let err = MlDsaJoseSigner::generate_private_jwk(algorithm, None)
            .err()
            .ok_or("unexpected key generation")?;
        assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);

        let public_jwk = serde_json::from_str(&private_jwk)?;
        let err = ExternalMlDsaJoseSigner::new("ml-kid", public_jwk, Arc::new(Provider(algorithm)))
            .unwrap_err();
        assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
    }
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_verifier_rejects_tampered_algorithm_header() -> TestResult {
    let private_jwk = mldsa_private_jwk([10_u8; 32], "ml-kid")?;
    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-87"),
        &private_jwk,
        "fallback",
    )?;
    let token = signer.sign_claims(&claims())?;
    let tampered = rewrite_header_alg(&token, "ML-DSA-44")?;

    let err =
        verify_claims_against_jwks::<MintedClaims>(&tampered, &signer.public_jwks()).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::VerificationFailed);
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_verifier_respects_context_algorithm_allowlist() -> TestResult {
    let private_jwk = mldsa_private_jwk([13_u8; 32], "ml-kid")?;
    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-87"),
        &private_jwk,
        "fallback",
    )?;
    let token = signer.sign_claims(&claims())?;

    let verified: VerifiedJws<MintedClaims> =
        verify_claims_against_jwks_with_header(&token, &signer.public_jwks())?;
    assert_eq!(verified.alg, "ML-DSA-87");

    let err = verify_claims_against_jwks_with_allowed_algs::<MintedClaims>(
        &token,
        &signer.public_jwks(),
        &["RS256"],
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_verifier_rejects_tampered_payload_and_signature_lengths() -> TestResult {
    let private_jwk = mldsa_private_jwk([16_u8; 32], "ml-kid")?;
    let signer = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-87"),
        &private_jwk,
        "fallback",
    )?;
    let token = signer.sign_claims(&claims())?;
    let (header, payload, signature) = parse_compact_jws(&token)?;
    let mut tampered_payload: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload.as_bytes())?)?;
    tampered_payload["scope"] = serde_json::Value::String("admin".to_string());
    let tampered_payload = format!(
        "{header}.{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&tampered_payload)?),
        signature
    );
    let err = verify_claims_against_jwks::<MintedClaims>(&tampered_payload, &signer.public_jwks())
        .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::VerificationFailed);

    let mut signature_bytes = URL_SAFE_NO_PAD.decode(signature.as_bytes())?;
    signature_bytes.pop();
    let truncated_signature =
        format!("{header}.{payload}.{}", URL_SAFE_NO_PAD.encode(signature_bytes));
    let err =
        verify_claims_against_jwks::<MintedClaims>(&truncated_signature, &signer.public_jwks())
            .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::VerificationFailed);
    Ok(())
}

#[cfg(feature = "pqc-openssl-unstable")]
#[test]
fn mldsa_private_jwk_rejects_mismatched_public_key() -> TestResult {
    let good_private = mldsa_private_jwk([11_u8; 32], "ml-kid")?;
    let wrong_public =
        MlDsaJoseSigner::from_seed_for_tests(MlDsaAlgorithm::MlDsa87, [12_u8; 32], "wrong")?
            .public_jwks()
            .keys[0]
            .pub_
            .clone()
            .ok_or_else(|| std::io::Error::other("missing public key"))?;
    let mut value: serde_json::Value = serde_json::from_str(&good_private)?;
    value["pub"] = serde_json::Value::String(wrong_public);

    let err = MlDsaJoseSigner::from_private_jwk_for_backend(
        &BackendSelection::parse("ML-DSA-87"),
        value.to_string(),
        "fallback",
    )
    .unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
    Ok(())
}

#[test]
fn public_jwk_rejects_non_signature_use() -> TestResult {
    let mut jwk = test_signer()?.public_jwks().keys[0].clone();
    jwk.use_ = "enc".to_string();
    let err = validate_public_jwk(&jwk).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);
    Ok(())
}

#[test]
fn akp_public_jwk_rejects_missing_pub_and_rsa_components() {
    let missing_pub = PublicJwk {
        kty: "AKP".to_string(),
        kid: "ml-kid".to_string(),
        use_: "sig".to_string(),
        alg: "ML-DSA-87".to_string(),
        n: None,
        e: None,
        pub_: None,
    };
    let err = akp_public_key_from_jwk(&missing_pub).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::InvalidKey);

    let with_rsa_components = PublicJwk {
        n: Some(URL_SAFE_NO_PAD.encode([1_u8; 256])),
        e: Some(URL_SAFE_NO_PAD.encode([0x01, 0x00, 0x01])),
        pub_: Some(URL_SAFE_NO_PAD.encode([0_u8; 2592])),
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
        alg: "ML-DSA-87".to_string(),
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
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ML-DSA-87","kid":"ml-kid","typ":"at+jwt"}"#);
    let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"user@example.com"}"#);
    let token = format!("{header}.{payload}.{}", URL_SAFE_NO_PAD.encode([0_u8; 4627]));
    let jwks = JwksDocument::new(vec![PublicJwk {
        kty: "AKP".to_string(),
        kid: "ml-kid".to_string(),
        use_: "sig".to_string(),
        alg: "ML-DSA-87".to_string(),
        n: None,
        e: None,
        pub_: Some(URL_SAFE_NO_PAD.encode([0_u8; 2592])),
    }]);
    let err = verify_claims_against_jwks::<MintedClaims>(&token, &jwks).unwrap_err();
    assert_eq!(err.kind, JoseErrorKind::UnsupportedAlgorithm);
}
