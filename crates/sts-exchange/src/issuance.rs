use sts_config::TokenExchangeMode;

use crate::{ConfiguredExchangeMode, ExchangeError};

/// Convert deployment config into the transport-neutral exchange mode.
pub fn configured_exchange_mode(mode: TokenExchangeMode) -> ConfiguredExchangeMode {
    match mode {
        TokenExchangeMode::Delegation => ConfiguredExchangeMode::Delegation,
        TokenExchangeMode::Impersonation => ConfiguredExchangeMode::Impersonation,
        TokenExchangeMode::Both => ConfiguredExchangeMode::Both,
    }
}

/// Choose the `client_id` claim for a minted delegation token (#179).
///
/// RFC 8693 §4.3 / RFC 9068 §2.2: the minted `client_id` carries "the client
/// identifier of the OAuth 2.0 client that requested the token". When a
/// `client_assertion` authenticated a client, that client's subject is the
/// requesting client and MUST be used; otherwise (delegation with only an
/// actor_token and no separate client authentication) the actor is the closest
/// available requesting identity and is used as the fallback. The actor is
/// preserved independently in the `act.sub` claim in both cases.
pub fn delegation_client_id(authenticated_client_sub: Option<&str>, actor_sub: &str) -> String {
    authenticated_client_sub.unwrap_or(actor_sub).to_string()
}

pub fn usable_issued_lifetime(exp: i64, now: i64) -> Result<i64, ExchangeError> {
    if exp <= now {
        return Err(ExchangeError::invalid_request(
            "issued token lifetime exhausted by input token expiry",
        ));
    }
    Ok(exp.saturating_sub(now))
}

/// Audience candidates accepted for OAuth JWT assertions sent to STS endpoints.
///
/// RFC 7523 assertions commonly target either the authorization-server issuer
/// identifier or the concrete endpoint URL. Keep both explicit so token,
/// introspection, revocation, and actor assertions do not drift independently.
pub fn assertion_audience_candidates(issuer: &str, endpoint: &str) -> Vec<String> {
    vec![issuer.to_string(), endpoint.to_string()]
}

/// Replay namespace for RFC 8693 actor assertions.
///
/// The issuer is part of the namespace so self-issued actor assertions and
/// trusted gateway-issued actor assertions cannot collide on the same actor
/// subject and `jti`.
pub fn actor_assertion_replay_key(actor_issuer: &str, actor_sub: &str, actor_jti: &str) -> String {
    format!("act:{actor_issuer}:{actor_sub}:{actor_jti}")
}
