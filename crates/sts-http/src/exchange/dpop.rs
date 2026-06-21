use super::*;

pub(super) fn validate_dpop_header(
    headers: &HeaderMap,
    state: &HttpState,
    now: i64,
) -> Result<Option<DpopBinding>, HttpError> {
    let mut proofs = headers.get_all(&DPOP_HEADER).iter();
    let Some(proof) = proofs.next() else {
        return Ok(None);
    };
    if proofs.next().is_some() {
        return Err(HttpError::invalid_dpop_proof("multiple DPoP header fields are not allowed"));
    }
    let proof = proof
        .to_str()
        .map_err(|_| HttpError::invalid_dpop_proof("DPoP proof missing or not a string"))?;
    validate_dpop_proof(DpopProofRequest {
        proof,
        htm: "POST",
        htu: &state.token_endpoint(),
        now,
        clock_skew_leeway: state.config.dpop_clock_skew_leeway,
    })
    .map(Some)
    .map_err(map_dpop_error)
}

pub(super) async fn record_dpop_replay(
    state: &HttpState,
    binding: &DpopBinding,
    now: i64,
) -> Result<(), HttpError> {
    state
        .replay
        .check_and_record(
            &dpop_replay_key(&state.config.our_issuer, &binding.jkt, &binding.jti),
            binding.replay_expires_at,
            now,
        )
        .await
        .map_err(map_dpop_replay_error)
}

pub(super) fn token_type_for_sender(binding: &Option<DpopBinding>) -> &'static str {
    if binding.is_some() { "DPoP" } else { "Bearer" }
}

fn map_dpop_error(err: DpopError) -> HttpError {
    HttpError::invalid_dpop_proof(err.message)
}

fn map_dpop_replay_error(err: sts_replay::ReplayError) -> HttpError {
    match err.kind {
        ReplayErrorKind::InvalidRequest | ReplayErrorKind::ReplayDetected => {
            HttpError::invalid_dpop_proof("DPoP proof replay detected")
        }
        ReplayErrorKind::StoreFull => HttpError::service_unavailable(err.message),
    }
}
