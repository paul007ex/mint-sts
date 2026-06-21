use std::fs;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sts_jose::PublicJwk;

use crate::util::{display_optional, sha256_bytes_hex_prefix};
use crate::{CliError, PRIVATE_JWK_MEMBERS, sanitize};

mod rotate;

#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) use rotate::RotationLock;
#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) use rotate::load_current_pqc_signing_key;
pub(crate) use rotate::{load_existing_overlap, rotate_signing_key};

#[derive(Clone, Copy)]
pub(crate) enum InspectMode {
    Jwks,
    SingleKey,
}

pub(crate) fn inspect_file(path: &Path, mode: InspectMode) -> Result<String, CliError> {
    let raw = fs::read_to_string(path)
        .map_err(|err| CliError::runtime(format!("failed to read {}: {err}", path.display())))?;
    inspect_json(&raw, mode)
}

pub(crate) fn inspect_json(raw: &str, mode: InspectMode) -> Result<String, CliError> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|err| CliError::usage(format!("invalid JSON: {err}")))?;
    let keys = normalize_jwks_value(&value)?;
    if matches!(mode, InspectMode::SingleKey) && keys.len() != 1 {
        return Err(CliError::usage("key inspect requires exactly one public JWK"));
    }
    let inspected = inspect_public_keys(&keys)?;
    Ok(render_inspection(&inspected, mode))
}

pub(crate) fn normalize_jwks_value(
    value: &serde_json::Value,
) -> Result<Vec<&serde_json::Map<String, serde_json::Value>>, CliError> {
    let Some(object) = value.as_object() else {
        return Err(CliError::usage("JWK input must be a JSON object"));
    };
    let raw_keys = match object.get("keys") {
        Some(serde_json::Value::Array(keys)) => keys.iter().collect::<Vec<_>>(),
        Some(_) => return Err(CliError::usage("JWKS keys member must be an array")),
        None => vec![value],
    };
    if raw_keys.is_empty() {
        return Err(CliError::usage("JWKS contains no keys"));
    }
    let mut keys = Vec::with_capacity(raw_keys.len());
    for key in raw_keys {
        let Some(object) = key.as_object() else {
            return Err(CliError::usage("JWK entries must be JSON objects"));
        };
        keys.push(object);
    }
    Ok(keys)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InspectedKey {
    index: usize,
    kid: Option<String>,
    kty: String,
    use_: Option<String>,
    alg: Option<String>,
    rsa_modulus_bits: Option<usize>,
    akp_public_bytes: Option<usize>,
    akp_public_sha256_prefix: Option<String>,
}

pub(crate) fn inspect_public_keys(
    keys: &[&serde_json::Map<String, serde_json::Value>],
) -> Result<Vec<InspectedKey>, CliError> {
    let mut inspected = Vec::with_capacity(keys.len());
    for (index, key) in keys.iter().enumerate() {
        if key.keys().any(|member| PRIVATE_JWK_MEMBERS.contains(&member.as_str())) {
            return Err(CliError::usage(format!(
                "key[{index}] contains non-public key material; refusing to inspect private or symmetric JWK input"
            )));
        }
        let kty = required_string(key, "kty", index)?;
        let kid = optional_string(key, "kid", index)?;
        let use_ = optional_string(key, "use", index)?;
        let alg = optional_string(key, "alg", index)?;
        let rsa_modulus_bits =
            if kty == "RSA" { Some(rsa_modulus_bits_from_key(key, index)?) } else { None };
        let (akp_public_bytes, akp_public_sha256_prefix) = if kty == "AKP" {
            let public = akp_public_from_key(key, index)?;
            (Some(public.len()), Some(sha256_bytes_hex_prefix(&public)))
        } else {
            (None, None)
        };
        inspected.push(InspectedKey {
            index,
            kid,
            kty,
            use_,
            alg,
            rsa_modulus_bits,
            akp_public_bytes,
            akp_public_sha256_prefix,
        });
    }
    Ok(inspected)
}

fn required_string(
    key: &serde_json::Map<String, serde_json::Value>,
    member: &str,
    index: usize,
) -> Result<String, CliError> {
    optional_string(key, member, index)?
        .ok_or_else(|| CliError::usage(format!("key[{index}] missing required member {member}")))
}

fn optional_string(
    key: &serde_json::Map<String, serde_json::Value>,
    member: &str,
    index: usize,
) -> Result<Option<String>, CliError> {
    key.get(member)
        .map(|value| {
            value.as_str().map(ToString::to_string).ok_or_else(|| {
                CliError::usage(format!("key[{index}] member {member} must be a string"))
            })
        })
        .transpose()
}

fn rsa_modulus_bits_from_key(
    key: &serde_json::Map<String, serde_json::Value>,
    index: usize,
) -> Result<usize, CliError> {
    let n = required_string(key, "n", index)?;
    let e = required_string(key, "e", index)?;
    let modulus = decode_base64url_uint("n", &n, index)?;
    let exponent = decode_base64url_uint("e", &e, index)?;
    if exponent.is_empty() || exponent.iter().all(|octet| *octet == 0) {
        return Err(CliError::usage(format!("key[{index}] RSA exponent is invalid")));
    }
    if modulus.is_empty() || modulus.iter().all(|octet| *octet == 0) {
        return Err(CliError::usage(format!("key[{index}] RSA modulus is invalid")));
    }
    let leading_bits = 8 - modulus[0].leading_zeros() as usize;
    Ok((modulus.len() - 1) * 8 + leading_bits)
}

fn decode_base64url_uint(member: &str, value: &str, index: usize) -> Result<Vec<u8>, CliError> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| CliError::usage(format!("key[{index}] member {member} is not base64url")))
}

fn akp_public_from_key(
    key: &serde_json::Map<String, serde_json::Value>,
    index: usize,
) -> Result<Vec<u8>, CliError> {
    if key.get("n").is_some() || key.get("e").is_some() {
        return Err(CliError::usage(format!(
            "key[{index}] AKP key must not contain RSA n/e members"
        )));
    }
    let alg = required_string(key, "alg", index)?;
    let algorithm = sts_jose::MlDsaAlgorithm::from_jose_alg(&alg)
        .ok_or_else(|| CliError::usage(format!("key[{index}] unsupported AKP alg {alg}")))?;
    let public = required_string(key, "pub", index)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(public)
        .map_err(|_| CliError::usage(format!("key[{index}] member pub is not base64url")))?;
    if bytes.len() != algorithm.public_key_len() {
        return Err(CliError::usage(format!(
            "key[{index}] AKP pub length must be {} bytes for {}",
            algorithm.public_key_len(),
            algorithm.jose_alg()
        )));
    }
    Ok(bytes)
}

pub(crate) fn akp_public_bytes(jwk: &PublicJwk) -> Result<usize, CliError> {
    let value = serde_json::to_value(jwk)
        .map_err(|err| CliError::runtime(format!("failed to inspect public JWK: {err}")))?;
    let object = value
        .as_object()
        .ok_or_else(|| CliError::runtime("public JWK did not serialize to an object"))?;
    akp_public_from_key(object, 0).map(|bytes| bytes.len())
}

#[cfg(feature = "pqc-openssl-unstable")]
pub(crate) fn akp_public_sha256_prefix(jwk: &PublicJwk) -> Result<String, CliError> {
    let value = serde_json::to_value(jwk)
        .map_err(|err| CliError::runtime(format!("failed to inspect public JWK: {err}")))?;
    let object = value
        .as_object()
        .ok_or_else(|| CliError::runtime("public JWK did not serialize to an object"))?;
    akp_public_from_key(object, 0).map(|bytes| sha256_bytes_hex_prefix(&bytes))
}

pub(crate) fn render_inspection(keys: &[InspectedKey], mode: InspectMode) -> String {
    let mut output = String::new();
    match mode {
        InspectMode::Jwks => {
            output.push_str("jwks_status=public\n");
            output.push_str(&format!("key_count={}\n", keys.len()));
        }
        InspectMode::SingleKey => {
            output.push_str("key_status=public\n");
        }
    }
    for key in keys {
        output.push_str(&format!("key[{}].kid={}\n", key.index, display_optional(&key.kid)));
        output.push_str(&format!("key[{}].kty={}\n", key.index, sanitize(&key.kty)));
        output.push_str(&format!("key[{}].use={}\n", key.index, display_optional(&key.use_)));
        output.push_str(&format!("key[{}].alg={}\n", key.index, display_optional(&key.alg)));
        if let Some(bits) = key.rsa_modulus_bits {
            output.push_str(&format!("key[{}].rsa_modulus_bits={bits}\n", key.index));
        }
        if let Some(bytes) = key.akp_public_bytes {
            output.push_str(&format!("key[{}].akp_public_bytes={bytes}\n", key.index));
        }
        if let Some(prefix) = &key.akp_public_sha256_prefix {
            output.push_str(&format!(
                "key[{}].akp_public_sha256_prefix={}\n",
                key.index,
                sanitize(prefix)
            ));
        }
    }
    output
}
