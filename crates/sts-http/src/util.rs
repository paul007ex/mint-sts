use super::*;

pub(crate) fn act_claim_from_value(value: &serde_json::Value) -> Result<ActClaim, HttpError> {
    act_claim_from_value_at_depth(value, 1)
}

pub(crate) fn public_cache_headers(max_age: i64) -> HeaderMap {
    let mut headers = security_headers();
    let value = format!("public, max-age={}", max_age.max(0));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_str(&value)
            .unwrap_or_else(|_| HeaderValue::from_static("public, max-age=0")),
    );
    headers
}

pub(crate) fn token_headers() -> HeaderMap {
    let mut headers = security_headers();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    headers
}

pub(crate) fn security_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers
}

pub(crate) fn new_jti() -> String {
    let mut bytes = [0_u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn sha256_hex_prefix(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    digest.iter().take(8).map(|byte| format!("{byte:02x}")).collect()
}

pub(crate) fn unix_now() -> i64 {
    // Fail CLOSED on a pre-epoch / broken clock (#144): return i64::MAX, not 0,
    // so a clock error makes everything appear expired (tokens rejected) rather
    // than making every exp/nbf check pass (fail-open). Mirrors sts_verify::now_unix.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(i64::MAX)
}

pub(crate) fn act_claim_from_value_at_depth(
    value: &serde_json::Value,
    depth: usize,
) -> Result<ActClaim, HttpError> {
    if depth > 10 {
        return Err(HttpError::invalid_request("act delegation chain too deep"));
    }
    let Some(obj) = value.as_object() else {
        return Err(HttpError::invalid_request("malformed prior act claim"));
    };
    let sub = obj
        .get("sub")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| HttpError::invalid_request("malformed prior act claim"))?
        .to_string();
    let iss = obj.get("iss").and_then(|value| value.as_str()).map(ToString::to_string);
    let act = obj
        .get("act")
        .map(|nested| act_claim_from_value_at_depth(nested, depth + 1))
        .transpose()?
        .map(Box::new);
    Ok(ActClaim { sub, iss, act })
}
