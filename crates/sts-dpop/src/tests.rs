use super::validation::{compact_parts, decode_json_part};
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use p256::ecdsa::SigningKey;
use p256::pkcs8::EncodePrivateKey;
use rand_core::OsRng;
use serde_json::{Value, json};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[test]
fn generated_holder_key_signs_valid_token_endpoint_proof() -> TestResult {
    let generated = DpopHolderKey::generate_private_jwk()?;
    let key = DpopHolderKey::from_private_jwk(&generated.private_jwk_json)?;
    assert_eq!(key.public_jkt(), generated.public_jkt);
    assert!(generated.private_jwk_json.contains("\"d\""));
    assert!(!generated.private_jwk_json.contains("\"k\""));

    let htu = dpop_htu_for_request_uri("https://sts.example/token?ignored=1#fragment")?;
    assert_eq!(htu, "https://sts.example/token");
    let proof = key.sign_proof(DpopProofBuild {
        htm: "POST".to_string(),
        htu: htu.clone(),
        iat: 100,
        jti: "proof-generated-1".to_string(),
    })?;

    let binding = validate_dpop_proof(DpopProofRequest {
        proof: &proof,
        htm: "POST",
        htu: &htu,
        now: 100,
        clock_skew_leeway: 5,
    })?;
    assert_eq!(binding.jkt, generated.public_jkt);
    assert_eq!(binding.jti, "proof-generated-1");

    let (header, _, _) = compact_parts(&proof)?;
    let header = decode_json_part(header, "header")?;
    assert_eq!(header["typ"], "dpop+jwt");
    assert_eq!(header["alg"], "ES256");
    assert!(header["jwk"].get("d").is_none());
    assert!(header["jwk"].get("k").is_none());
    Ok(())
}

#[test]
fn generated_holder_key_proof_rejects_wrong_method_or_uri() -> TestResult {
    let generated = DpopHolderKey::generate_private_jwk()?;
    let key = DpopHolderKey::from_private_jwk(&generated.private_jwk_json)?;
    let proof = key.sign_proof(DpopProofBuild {
        htm: "POST".to_string(),
        htu: "https://sts.example/token".to_string(),
        iat: 100,
        jti: "proof-wrong-target".to_string(),
    })?;

    let wrong_method = validate_dpop_proof(DpopProofRequest {
        proof: &proof,
        htm: "GET",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 5,
    })
    .unwrap_err();
    assert!(wrong_method.message.contains("htm"));

    let wrong_uri = validate_dpop_proof(DpopProofRequest {
        proof: &proof,
        htm: "POST",
        htu: "https://sts.example/other",
        now: 100,
        clock_skew_leeway: 5,
    })
    .unwrap_err();
    assert!(wrong_uri.message.contains("htu"));
    Ok(())
}

#[test]
fn rfc9449_dpop_htm_matches_http_method_case_sensitively() -> TestResult {
    let generated = DpopHolderKey::generate_private_jwk()?;
    let key = DpopHolderKey::from_private_jwk(&generated.private_jwk_json)?;
    let proof = key.sign_proof(DpopProofBuild {
        htm: "post".to_string(),
        htu: "https://sts.example/token".to_string(),
        iat: 100,
        jti: "proof-lowercase-method".to_string(),
    })?;

    let err = match validate_dpop_proof(DpopProofRequest {
        proof: &proof,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 5,
    }) {
        Ok(_) => return Err("lowercase DPoP htm was accepted for uppercase request method".into()),
        Err(err) => err,
    };
    assert!(err.message.contains("htm"));
    Ok(())
}

#[test]
fn holder_key_loader_rejects_mismatched_or_symmetric_private_material() -> TestResult {
    let generated = DpopHolderKey::generate_private_jwk()?;
    let mut value: Value = serde_json::from_str(&generated.private_jwk_json)?;
    value["x"] = json!(URL_SAFE_NO_PAD.encode([1_u8; 32]));
    let err = match DpopHolderKey::from_private_jwk(&value.to_string()) {
        Ok(_) => return Err("mismatched coordinates must fail".into()),
        Err(err) => err,
    };
    assert!(err.message.contains("coordinates"));

    let err = match DpopHolderKey::from_private_jwk(r#"{"kty":"oct","k":"secret"}"#) {
        Ok(_) => return Err("symmetric key must fail".into()),
        Err(err) => err,
    };
    assert!(err.message.contains("missing"));
    Ok(())
}

#[test]
fn generated_jti_is_bounded() {
    let jti = generate_dpop_jti();
    assert!(!jti.is_empty());
    assert!(jti.len() <= MAX_DPOP_JTI_LEN);
}

fn es256_proof(now: i64, jti: &str, htm: &str, htu: &str) -> TestResult<String> {
    es256_proof_with_claims(json!({
        "jti": jti,
        "htm": htm,
        "htu": htu,
        "iat": now,
    }))
}

fn es256_proof_with_claims(claims: Value) -> TestResult<String> {
    let signing_key = SigningKey::random(&mut OsRng);
    es256_proof_with_header_and_claims(signing_key, claims, |header| header)
}

fn es256_proof_with_header_and_claims(
    signing_key: SigningKey,
    claims: Value,
    mutate_header: impl FnOnce(Header) -> Header,
) -> TestResult<String> {
    let verifying_key = signing_key.verifying_key();
    let point = verifying_key.to_encoded_point(false);
    let x = point.x().ok_or("missing x coordinate")?;
    let y = point.y().ok_or("missing y coordinate")?;
    let jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
        "alg": "ES256",
    });
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some(DPOP_TYP.to_string());
    header.jwk = Some(serde_json::from_value(jwk)?);
    let header = mutate_header(header);
    let der = signing_key.to_pkcs8_der()?;
    Ok(encode(&header, &claims, &EncodingKey::from_ec_der(der.as_bytes()))?)
}

fn mutate_header_segment(proof: &str, mutate: impl FnOnce(&mut Value)) -> TestResult<String> {
    let mut parts = proof.split('.');
    let header = parts.next().ok_or("header")?;
    let payload = parts.next().ok_or("payload")?;
    let signature = parts.next().ok_or("signature")?;
    let mut header_json: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header.as_bytes())?)?;
    mutate(&mut header_json);
    Ok(format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header_json)?),
        payload,
        signature
    ))
}

#[test]
fn accepts_valid_es256_proof_and_computes_binding() -> TestResult {
    let proof = es256_proof(100, "proof-1", "POST", "https://STS.EXAMPLE:443/token?x=1")?;
    let binding = validate_dpop_proof(DpopProofRequest {
        proof: &proof,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 30,
    })?;
    assert_eq!(binding.jti, "proof-1");
    assert_eq!(binding.iat, 100);
    assert_eq!(binding.replay_expires_at, 130);
    assert!(!binding.jkt.is_empty());
    Ok(())
}

#[test]
fn rejects_wrong_typ() -> TestResult {
    let signing_key = SigningKey::random(&mut OsRng);
    let proof = es256_proof_with_header_and_claims(
        signing_key,
        json!({
            "jti": "proof-2",
            "htm": "POST",
            "htu": "https://sts.example/token",
            "iat": 100,
        }),
        |mut header| {
            header.typ = Some("JWT".to_string());
            header
        },
    )?;
    let err = validate_dpop_proof(DpopProofRequest {
        proof: &proof,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 30,
    })
    .unwrap_err();
    assert!(err.message.contains("typ"));
    Ok(())
}

#[test]
fn rejects_none_or_mac_alg_before_signature_use() -> TestResult {
    let proof = es256_proof(100, "proof-alg", "POST", "https://sts.example/token")?;
    for alg in ["none", "HS256"] {
        let proof = mutate_header_segment(&proof, |header| {
            if let Some(obj) = header.as_object_mut() {
                obj.insert("alg".to_string(), json!(alg));
            }
        })?;
        let err = validate_dpop_proof(DpopProofRequest {
            proof: &proof,
            htm: "POST",
            htu: "https://sts.example/token",
            now: 100,
            clock_skew_leeway: 30,
        })
        .unwrap_err();
        assert!(err.message.contains("not an allowed asymmetric algorithm"));
    }
    Ok(())
}

#[test]
fn rejects_bad_signature() -> TestResult {
    let proof = es256_proof(100, "proof-bad-sig", "POST", "https://sts.example/token")?;
    let mut parts = proof.rsplitn(2, '.');
    let signature = parts.next().ok_or("signature")?;
    let signed = parts.next().ok_or("signed content")?;
    let mut signature = signature.to_string();
    let replacement = if signature.ends_with('A') { 'B' } else { 'A' };
    signature.pop();
    signature.push(replacement);
    let proof = format!("{signed}.{signature}");
    let err = validate_dpop_proof(DpopProofRequest {
        proof: &proof,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 30,
    })
    .unwrap_err();
    assert!(err.message.contains("signature"));
    Ok(())
}

#[test]
fn rejects_missing_required_claim() -> TestResult {
    let proof = es256_proof_with_claims(json!({
        "htm": "POST",
        "htu": "https://sts.example/token",
        "iat": 100,
    }))?;
    let err = validate_dpop_proof(DpopProofRequest {
        proof: &proof,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 30,
    })
    .unwrap_err();
    assert!(err.message.contains("jti"));
    Ok(())
}

#[test]
fn rejects_method_or_uri_mismatch() -> TestResult {
    let wrong_method = es256_proof(100, "proof-wrong-method", "GET", "https://sts.example/token")?;
    let err = validate_dpop_proof(DpopProofRequest {
        proof: &wrong_method,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 30,
    })
    .unwrap_err();
    assert!(err.message.contains("htm"));

    let wrong_uri = es256_proof(100, "proof-wrong-uri", "POST", "https://sts.example/other")?;
    let err = validate_dpop_proof(DpopProofRequest {
        proof: &wrong_uri,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 30,
    })
    .unwrap_err();
    assert!(err.message.contains("htu"));
    Ok(())
}

#[test]
fn rfc9449_dpop_htu_keeps_path_trailing_slash_significant() -> TestResult {
    let proof =
        es256_proof(100, "proof-trailing-slash-path", "POST", "https://sts.example/token/")?;
    let err = match validate_dpop_proof(DpopProofRequest {
        proof: &proof,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 30,
    }) {
        Ok(_) => return Err("DPoP htu with a different path trailing slash was accepted".into()),
        Err(err) => err,
    };
    assert!(err.message.contains("htu"));
    Ok(())
}

#[test]
fn rejects_private_jwk_members_before_signature_use() -> TestResult {
    let proof = es256_proof(100, "proof-3", "POST", "https://sts.example/token")?;
    let proof = mutate_header_segment(&proof, |header| {
        if let Some(jwk) = header.get_mut("jwk").and_then(Value::as_object_mut) {
            jwk.insert("d".to_string(), json!("secret"));
        }
    })?;
    let err = validate_dpop_proof(DpopProofRequest {
        proof: &proof,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 30,
    })
    .unwrap_err();
    assert!(err.message.contains("private key"));
    Ok(())
}

#[test]
fn rejects_stale_iat_and_oversized_jti() -> TestResult {
    let stale = es256_proof(60, "proof-4", "POST", "https://sts.example/token")?;
    let err = validate_dpop_proof(DpopProofRequest {
        proof: &stale,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 30,
    })
    .unwrap_err();
    assert!(err.message.contains("outside"));

    let future = es256_proof(131, "proof-future", "POST", "https://sts.example/token")?;
    let err = validate_dpop_proof(DpopProofRequest {
        proof: &future,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 30,
    })
    .unwrap_err();
    assert!(err.message.contains("outside"));

    let long_jti = "x".repeat(MAX_DPOP_JTI_LEN + 1);
    let oversized = es256_proof(100, &long_jti, "POST", "https://sts.example/token")?;
    let err = validate_dpop_proof(DpopProofRequest {
        proof: &oversized,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 30,
    })
    .unwrap_err();
    assert!(err.message.contains("jti"));
    Ok(())
}

#[test]
fn rejects_oversized_proof_before_parsing() {
    let proof = "x".repeat(MAX_DPOP_PROOF_LEN + 1);
    let err = validate_dpop_proof(DpopProofRequest {
        proof: &proof,
        htm: "POST",
        htu: "https://sts.example/token",
        now: 100,
        clock_skew_leeway: 30,
    })
    .unwrap_err();
    assert!(err.message.contains("exceeds"));
}
