use crate::HttpError;
use sts_replay::{ReplayError, ReplayErrorKind};
use sts_verify::{VerifyError, VerifyErrorKind};

pub(super) fn map_subject_verify_error(err: &VerifyError) -> HttpError {
    // #216: RFC 8693 §2.2.1 — if either token is invalid, the OAuth error is
    // invalid_request. Keep low-level verifier details out of the response body.
    match err.kind {
        VerifyErrorKind::InvalidAudience
        | VerifyErrorKind::InvalidIssuer
        | VerifyErrorKind::InvalidLifetime
        | VerifyErrorKind::InvalidToken
        | VerifyErrorKind::InvalidClaims => {
            HttpError::invalid_request("subject_token is malformed or invalid")
        }
        _ => HttpError::invalid_request("subject_token is malformed or invalid"),
    }
}

pub(super) fn map_replay_error(err: ReplayError) -> HttpError {
    match err.kind {
        ReplayErrorKind::InvalidRequest | ReplayErrorKind::ReplayDetected => {
            HttpError::invalid_request(err.message)
        }
        ReplayErrorKind::StoreFull => HttpError::service_unavailable(err.message),
    }
}
