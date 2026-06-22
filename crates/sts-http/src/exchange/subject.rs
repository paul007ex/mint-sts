use super::errors::map_subject_verify_error;
use super::*;

pub(super) struct VerifiedSubject {
    pub(super) claims: SubjectTokenClaims,
    pub(super) sub: String,
}

pub(super) fn verify_subject_exchange(
    state: &HttpState,
    subject_token: &str,
) -> Result<VerifiedSubject, HttpError> {
    let expected_subject_audiences =
        state.config.expected_subject_aud.iter().cloned().collect::<Vec<_>>();
    let claims = verify_subject_token(
        subject_token,
        &state.subject_jwks,
        &state.config.idp_issuer,
        &expected_subject_audiences,
        &state.config.subject_token_signing_algs,
        state.config.clock_skew_leeway,
    )
    .map_err(|err| map_subject_verify_error(&err))?;
    let sub = claims
        .sub
        .clone()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| HttpError::invalid_grant("subject token missing sub"))?;
    Ok(VerifiedSubject { claims, sub })
}
