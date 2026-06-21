use aws_lc_rs::signature::RsaKeyPair;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use simple_asn1::{ASN1Block, BigInt, BigUint};

use crate::{JoseError, JoseErrorKind, PublicJwk, decode_jwk_component};

#[derive(Debug, Deserialize)]
pub(crate) struct PrivateRsaJwk {
    pub(crate) kty: String,
    pub(crate) kid: Option<String>,
    pub(crate) n: String,
    pub(crate) e: String,
    pub(crate) d: String,
    pub(crate) p: String,
    pub(crate) q: String,
    pub(crate) dp: Option<String>,
    pub(crate) dq: Option<String>,
    pub(crate) qi: Option<String>,
}

pub(crate) fn rsa_private_jwk_to_pkcs1_der(jwk: &PrivateRsaJwk) -> Result<Vec<u8>, JoseError> {
    let n = decode_jwk_component("n", &jwk.n)?;
    let e = decode_jwk_component("e", &jwk.e)?;
    let d = decode_jwk_component("d", &jwk.d)?;
    let p = decode_jwk_component("p", &jwk.p)?;
    let q = decode_jwk_component("q", &jwk.q)?;
    let dp = decode_required_private_component("dp", jwk.dp.as_deref())?;
    let dq = decode_required_private_component("dq", jwk.dq.as_deref())?;
    let qi = decode_required_private_component("qi", jwk.qi.as_deref())?;

    let blocks = vec![
        ASN1Block::Integer(0, BigInt::from(0)),
        positive_integer_block("n", &n)?,
        positive_integer_block("e", &e)?,
        positive_integer_block("d", &d)?,
        positive_integer_block("p", &p)?,
        positive_integer_block("q", &q)?,
        positive_integer_block("dp", &dp)?,
        positive_integer_block("dq", &dq)?,
        positive_integer_block("qi", &qi)?,
    ];
    simple_asn1::to_der(&ASN1Block::Sequence(0, blocks)).map_err(|e| {
        JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("failed to encode RSA private JWK as PKCS#1 DER: {e}"),
        )
    })
}

pub(crate) fn private_jwk_json_from_pkcs8_der(
    private_der: &[u8],
    public_jwk: &PublicJwk,
) -> Result<String, JoseError> {
    let pkcs1_der = normalize_rsa_private_key_der(private_der)?;
    let blocks = simple_asn1::from_der(&pkcs1_der).map_err(|e| {
        JoseError::new(JoseErrorKind::InvalidKey, format!("invalid generated RSA key DER: {e}"))
    })?;
    let sequence = match blocks.as_slice() {
        [ASN1Block::Sequence(_, sequence)] => sequence,
        _ => {
            return Err(JoseError::new(
                JoseErrorKind::InvalidKey,
                "invalid generated RSA key DER: expected PKCS#1 sequence",
            ));
        }
    };
    if sequence.len() < 9 {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            "invalid generated RSA key DER: missing RSA private key components",
        ));
    }

    let jwk = serde_json::json!({
        "kty": "RSA",
        "kid": public_jwk.kid.clone(),
        "use": "sig",
        "alg": "RS256",
        "n": rsa_integer_component(sequence, 1, "n")?,
        "e": rsa_integer_component(sequence, 2, "e")?,
        "d": rsa_integer_component(sequence, 3, "d")?,
        "p": rsa_integer_component(sequence, 4, "p")?,
        "q": rsa_integer_component(sequence, 5, "q")?,
        "dp": rsa_integer_component(sequence, 6, "dp")?,
        "dq": rsa_integer_component(sequence, 7, "dq")?,
        "qi": rsa_integer_component(sequence, 8, "qi")?,
    });
    serde_json::to_string_pretty(&jwk).map(|json| format!("{json}\n")).map_err(|e| {
        JoseError::new(JoseErrorKind::InvalidKey, format!("encode generated RSA JWK failed: {e}"))
    })
}

pub(crate) fn normalize_rsa_private_key_der(private_der: &[u8]) -> Result<Vec<u8>, JoseError> {
    if RsaKeyPair::from_der(private_der).is_ok() {
        return Ok(private_der.to_vec());
    }
    extract_pkcs8_private_key_octets(private_der)
}

fn decode_required_private_component(
    name: &str,
    value: Option<&str>,
) -> Result<Vec<u8>, JoseError> {
    let value = value.ok_or_else(|| {
        JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("RSA private JWK missing CRT member {name}"),
        )
    })?;
    decode_jwk_component(name, value)
}

fn rsa_integer_component(
    sequence: &[ASN1Block],
    index: usize,
    name: &str,
) -> Result<String, JoseError> {
    let Some(ASN1Block::Integer(_, value)) = sequence.get(index) else {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("invalid generated RSA key DER: missing integer {name}"),
        ));
    };
    if value <= &BigInt::from(0) {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("invalid generated RSA key DER: non-positive integer {name}"),
        ));
    }
    let (_, bytes) = value.to_bytes_be();
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn positive_integer_block(name: &str, bytes: &[u8]) -> Result<ASN1Block, JoseError> {
    if bytes.is_empty() || bytes.iter().all(|byte| *byte == 0) {
        return Err(JoseError::new(
            JoseErrorKind::InvalidKey,
            format!("invalid RSA private JWK {name}: zero unsigned integer"),
        ));
    }
    Ok(ASN1Block::Integer(0, BigInt::from(BigUint::from_bytes_be(bytes))))
}

fn extract_pkcs8_private_key_octets(private_der: &[u8]) -> Result<Vec<u8>, JoseError> {
    let blocks = simple_asn1::from_der(private_der).map_err(|e| {
        JoseError::new(JoseErrorKind::InvalidKey, format!("invalid RSA private key DER: {e}"))
    })?;
    find_first_octet_string(&blocks).ok_or_else(|| {
        JoseError::new(
            JoseErrorKind::InvalidKey,
            "invalid RSA private key DER: PKCS#8 privateKey octets not found",
        )
    })
}

fn find_first_octet_string(blocks: &[ASN1Block]) -> Option<Vec<u8>> {
    for block in blocks {
        match block {
            ASN1Block::OctetString(_, value) => return Some(value.clone()),
            ASN1Block::Sequence(_, values) | ASN1Block::Set(_, values) => {
                if let Some(value) = find_first_octet_string(values) {
                    return Some(value);
                }
            }
            ASN1Block::Explicit(_, _, _, inner) => {
                if let Some(value) = find_first_octet_string(std::slice::from_ref(inner.as_ref())) {
                    return Some(value);
                }
            }
            _ => {}
        }
    }
    None
}
