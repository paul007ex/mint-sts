use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sts_config::TokenExchangeMode;
use sts_core::{ACCESS_TOKEN_TYPE, ActClaim, MintedClaims, build_act, build_scoped_payload};

use crate::{ConfiguredExchangeMode, ExchangeError, SigningDecision};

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSubjectInput {
    pub sub: String,
    pub exp: i64,
    pub prior_act: Option<ActClaim>,
    pub auth_time: Option<i64>,
    pub acr: Option<String>,
    pub amr: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedActorInput {
    pub iss: String,
    pub sub: String,
    pub exp: i64,
    pub jti: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationIssuanceInput {
    pub issuer: String,
    pub subject: VerifiedSubjectInput,
    pub actor: VerifiedActorInput,
    pub authenticated_client_sub: Option<String>,
    pub audience: String,
    pub scope: String,
    pub issued_at: i64,
    pub scoped_token_ttl: i64,
    pub issued_jti: String,
    pub cnf_jkt: Option<String>,
    pub signing_decision: SigningDecision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImpersonationIssuanceInput {
    pub issuer: String,
    pub subject: VerifiedSubjectInput,
    pub client_sub: String,
    pub client_exp: i64,
    pub audience: String,
    pub scope: String,
    pub issued_at: i64,
    pub scoped_token_ttl: i64,
    pub issued_jti: String,
    pub cnf_jkt: Option<String>,
    pub signing_decision: SigningDecision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedExchangeActor {
    Delegation { actor: VerifiedActorInput, authenticated_client_sub: Option<String> },
    Impersonation { client_sub: String, client_exp: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedExchangeIssuanceInput {
    pub issuer: String,
    pub subject: VerifiedSubjectInput,
    pub actor: VerifiedExchangeActor,
    pub audience: String,
    pub scope: String,
    pub issued_at: i64,
    pub scoped_token_ttl: i64,
    pub issued_jti: String,
    pub cnf_jkt: Option<String>,
    pub signing_decision: SigningDecision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayRecord {
    pub key: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuancePlan {
    pub payload: MintedClaims,
    pub scope: String,
    pub expires_in: i64,
    pub signing_decision: SigningDecision,
    pub replay_records: Vec<ReplayRecord>,
}

/// OAuth token response body for this STS token-exchange profile.
///
/// HTTP adapters still own headers and JSON rendering. Signing backends still
/// own producing `access_token`. This type only captures the protocol response
/// shape once a runtime has signed the issued claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenExchangeResponse {
    pub access_token: String,
    pub issued_token_type: String,
    pub token_type: String,
    pub expires_in: i64,
    pub scope: String,
    /// Safe STS-selected minted-token signing algorithm; not caller-controlled.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signing_alg_selected: String,
    /// True only when explicit policy allowed non-PQC fallback under PQC preference.
    #[serde(default)]
    pub pqc_fallback: bool,
    /// Sanitized fallback reason suitable for logs, metrics, and canaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_fallback_reason: Option<String>,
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

/// Build the post-verification delegation issuance plan.
///
/// This is intentionally side-effect-free. It decides the minted claim set,
/// lifetime, selected signing metadata, and replay records the caller must
/// perform. The HTTP/runtime layer still owns replay store calls, DPoP replay,
/// and JOSE signing execution.
pub fn delegation_issuance_plan(
    input: DelegationIssuanceInput,
) -> Result<IssuancePlan, ExchangeError> {
    let actor_jti = input.actor.jti.trim();
    if actor_jti.is_empty() {
        return Err(ExchangeError::invalid_request("actor_token jti must be a non-empty string"));
    }
    let exp = issued_token_exp(
        input.issued_at,
        input.scoped_token_ttl,
        input.subject.exp,
        input.actor.exp,
    );
    let expires_in = usable_issued_lifetime(exp, input.issued_at)?;
    let act = build_act(input.actor.sub.clone(), input.subject.prior_act);
    let client_id =
        delegation_client_id(input.authenticated_client_sub.as_deref(), input.actor.sub.as_str());
    let scope = input.scope;
    let payload = issued_token_payload(IssuedTokenPayloadInput {
        issuer: input.issuer,
        subject: input.subject.sub,
        audience: input.audience,
        scope: scope.clone(),
        issued_at: input.issued_at,
        expires_at: exp,
        jti: input.issued_jti,
        client_id,
        act: Some(act),
        cnf_jkt: input.cnf_jkt,
        auth_time: input.subject.auth_time,
        acr: input.subject.acr,
        amr: input.subject.amr,
    });
    Ok(IssuancePlan {
        payload,
        scope,
        expires_in,
        signing_decision: input.signing_decision,
        replay_records: vec![ReplayRecord {
            key: actor_assertion_replay_key(&input.actor.iss, &input.actor.sub, actor_jti),
            expires_at: input.actor.exp,
        }],
    })
}

/// Build the post-verification impersonation issuance plan.
///
/// Client assertion replay remains a caller-owned side effect because the
/// client-auth boundary also owns invalid_client error mapping.
pub fn impersonation_issuance_plan(
    input: ImpersonationIssuanceInput,
) -> Result<IssuancePlan, ExchangeError> {
    let exp = issued_token_exp(
        input.issued_at,
        input.scoped_token_ttl,
        input.subject.exp,
        input.client_exp,
    );
    let expires_in = usable_issued_lifetime(exp, input.issued_at)?;
    let scope = input.scope;
    let payload = issued_token_payload(IssuedTokenPayloadInput {
        issuer: input.issuer,
        subject: input.subject.sub,
        audience: input.audience,
        scope: scope.clone(),
        issued_at: input.issued_at,
        expires_at: exp,
        jti: input.issued_jti,
        client_id: input.client_sub,
        act: None,
        cnf_jkt: input.cnf_jkt,
        auth_time: input.subject.auth_time,
        acr: input.subject.acr,
        amr: input.subject.amr,
    });
    Ok(IssuancePlan {
        payload,
        scope,
        expires_in,
        signing_decision: input.signing_decision,
        replay_records: Vec::new(),
    })
}

/// Build the post-verification issuance plan for either supported exchange mode.
///
/// This is the library-facing boundary for already-verified exchange context.
/// Callers must perform subject-token verification, actor/client assertion
/// verification, DPoP proof validation, target/client/actor/may_act gates, and
/// impersonation policy checks before calling this function. The returned plan is
/// side-effect-free: replay writes, DPoP replay recording, JOSE signing, and
/// audit remain caller-owned runtime operations.
pub fn verified_exchange_issuance_plan(
    input: VerifiedExchangeIssuanceInput,
) -> Result<IssuancePlan, ExchangeError> {
    match input.actor {
        VerifiedExchangeActor::Delegation { actor, authenticated_client_sub } => {
            delegation_issuance_plan(DelegationIssuanceInput {
                issuer: input.issuer,
                subject: input.subject,
                actor,
                authenticated_client_sub,
                audience: input.audience,
                scope: input.scope,
                issued_at: input.issued_at,
                scoped_token_ttl: input.scoped_token_ttl,
                issued_jti: input.issued_jti,
                cnf_jkt: input.cnf_jkt,
                signing_decision: input.signing_decision,
            })
        }
        VerifiedExchangeActor::Impersonation { client_sub, client_exp } => {
            impersonation_issuance_plan(ImpersonationIssuanceInput {
                issuer: input.issuer,
                subject: input.subject,
                client_sub,
                client_exp,
                audience: input.audience,
                scope: input.scope,
                issued_at: input.issued_at,
                scoped_token_ttl: input.scoped_token_ttl,
                issued_jti: input.issued_jti,
                cnf_jkt: input.cnf_jkt,
                signing_decision: input.signing_decision,
            })
        }
    }
}

pub fn usable_issued_lifetime(exp: i64, now: i64) -> Result<i64, ExchangeError> {
    if exp <= now {
        return Err(ExchangeError::invalid_request(
            "issued token lifetime exhausted by input token expiry",
        ));
    }
    Ok(exp.saturating_sub(now))
}

/// Build the protocol response body after the runtime signs issued claims.
///
/// `token_type` is caller-provided because sender-constraint selection belongs
/// to the runtime that validated DPoP or other proof material.
pub fn token_exchange_response(
    access_token: String,
    token_type: impl Into<String>,
    plan: IssuancePlan,
) -> TokenExchangeResponse {
    TokenExchangeResponse {
        access_token,
        issued_token_type: ACCESS_TOKEN_TYPE.to_string(),
        token_type: token_type.into(),
        expires_in: plan.expires_in,
        scope: plan.scope,
        signing_alg_selected: plan.signing_decision.alg,
        pqc_fallback: plan.signing_decision.pqc_fallback,
        pqc_fallback_reason: plan.signing_decision.pqc_fallback_reason.map(ToString::to_string),
    }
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
/// subject and `jti`. The replay key is versioned, bounded, and hashes a
/// length-prefixed tuple so delimiter-bearing claim values cannot collide.
pub fn actor_assertion_replay_key(actor_issuer: &str, actor_sub: &str, actor_jti: &str) -> String {
    replay_tuple_key("act:v1", &[actor_issuer, actor_sub, actor_jti])
}

/// Replay namespace for RFC 7523 private_key_jwt client assertions.
///
/// Client assertion replay is recorded by the HTTP/client-auth boundary so it
/// can preserve `invalid_client` error mapping, but the opaque key construction
/// belongs with the exchange protocol helpers.
pub fn client_assertion_replay_key(client_sub: &str, client_jti: &str) -> String {
    replay_tuple_key("ca:v1", &[client_sub, client_jti])
}

fn replay_tuple_key(prefix: &str, fields: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update([0]);
    for field in fields {
        hasher.update(field.len().to_be_bytes());
        hasher.update(field.as_bytes());
    }
    format!("{prefix}:{}", hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
