use sts_config::TokenExchangeMode;
use sts_core::{ActClaim, MintedClaims, build_scoped_payload};

use crate::{ConfiguredExchangeMode, ExchangeError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedTokenPayloadInput {
    pub issuer: String,
    pub subject: String,
    pub audience: String,
    pub scope: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub jti: String,
    pub client_id: String,
    pub act: Option<ActClaim>,
    pub cnf_jkt: Option<String>,
    pub auth_time: Option<i64>,
    pub acr: Option<String>,
    pub amr: Vec<String>,
}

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

/// Cap issued-token expiry by local STS TTL and both validated input tokens.
///
/// RFC 8693 does not require a token exchange response to inherit the full
/// lifetime of any input token. For this STS profile, issued tokens must expire
/// no later than the configured STS TTL, the subject token, and the actor/client
/// credential used for the exchange.
pub fn issued_token_exp(now: i64, scoped_token_ttl: i64, subject_exp: i64, actor_exp: i64) -> i64 {
    [now.saturating_add(scoped_token_ttl), subject_exp, actor_exp].into_iter().min().unwrap_or(now)
}

/// Build the issued STS access-token claim set for this token-exchange profile.
///
/// This keeps RFC 8693/RFC 9068 claim-shaping in the transport-neutral exchange
/// layer while leaving JOSE signing execution in the caller's signing backend.
pub fn issued_token_payload(input: IssuedTokenPayloadInput) -> MintedClaims {
    let mut payload = build_scoped_payload(
        input.issuer,
        input.subject,
        input.audience,
        input.scope,
        input.issued_at,
        input.expires_at,
        input.jti,
        input.client_id,
        input.act,
        input.cnf_jkt,
    );
    payload.auth_time = input.auth_time;
    payload.acr = input.acr;
    payload.amr = input.amr;
    payload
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
