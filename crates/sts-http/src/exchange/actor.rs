use super::client_auth::key_binding_registry;
use super::*;

pub(super) fn verify_actor_token(
    state: &HttpState,
    actor_token: &str,
    subject_token: &str,
) -> Result<AssertionClaims, HttpError> {
    let audiences =
        assertion_audience_candidates(&state.config.our_issuer, &state.token_endpoint());
    let key_binding_registry = key_binding_registry(state);
    let self_issued = verify_assertion_with_allowed_algs(
        actor_token,
        &state.actor_jwks,
        &state.config.inbound_assertion_algs,
        AssertionVerificationOptions {
            expected_issuer: &state.config.our_issuer,
            expected_audiences: &audiences,
            clock_skew_leeway: state.config.clock_skew_leeway,
            max_ttl: state.config.assertion_max_ttl,
            binding_subject_token: Some(subject_token),
            require_subject_binding: state.config.require_subject_binding,
            key_binding_registry: Some(&key_binding_registry),
            issuer_policy: AssertionIssuerPolicy::SelfIssued,
        },
    );
    if let Ok(claims) = self_issued {
        return Ok(claims);
    }

    for trusted in state.config.trusted_actor_issuers.values() {
        let trusted_claims = verify_assertion_with_allowed_algs(
            actor_token,
            &state.actor_jwks,
            &state.config.inbound_assertion_algs,
            AssertionVerificationOptions {
                expected_issuer: &state.config.our_issuer,
                expected_audiences: &audiences,
                clock_skew_leeway: state.config.clock_skew_leeway,
                max_ttl: state.config.assertion_max_ttl,
                binding_subject_token: Some(subject_token),
                require_subject_binding: trusted.require_subject_binding,
                key_binding_registry: None,
                issuer_policy: AssertionIssuerPolicy::TrustedIssuer {
                    issuer: &trusted.issuer,
                    allowed_kids: &trusted.allowed_kids,
                },
            },
        );
        if let Ok(claims) = trusted_claims {
            if trusted.allowed_actor_subjects.contains(&claims.sub) {
                return Ok(claims);
            }
            return Err(HttpError::invalid_request(
                "actor identity not permitted for trusted actor issuer",
            ));
        }
    }

    self_issued.map_err(|_| HttpError::invalid_request("actor_token is malformed or invalid"))
}
