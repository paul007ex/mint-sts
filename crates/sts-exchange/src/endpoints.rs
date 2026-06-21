use crate::ExchangeError;
use url::{Host, Url};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StsEndpoints {
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub introspection_endpoint: String,
    pub revocation_endpoint: String,
}

impl StsEndpoints {
    pub fn for_issuer(issuer: &str) -> Result<Self, ExchangeError> {
        let issuer = validate_issuer(issuer)?;
        Ok(Self::from_validated_issuer(&issuer))
    }

    pub fn from_validated_issuer(issuer: &str) -> Self {
        let issuer = issuer.trim().trim_end_matches('/');
        Self {
            token_endpoint: format!("{issuer}/token"),
            jwks_uri: format!("{issuer}/jwks"),
            introspection_endpoint: format!("{issuer}/introspect"),
            revocation_endpoint: format!("{issuer}/revoke"),
        }
    }
}

fn validate_issuer(issuer: &str) -> Result<String, ExchangeError> {
    let issuer = issuer.trim();
    if issuer.is_empty() {
        return Err(ExchangeError::invalid_request("issuer must not be empty"));
    }
    if issuer.chars().any(char::is_whitespace) {
        return Err(ExchangeError::invalid_request("issuer must not contain whitespace"));
    }
    let parsed = Url::parse(issuer).map_err(|err| {
        ExchangeError::invalid_request(format!("issuer must be an absolute URL: {err}"))
    })?;
    if parsed.host_str().is_none() {
        return Err(ExchangeError::invalid_request("issuer must include a host"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(ExchangeError::invalid_request(
            "issuer must not contain a query or fragment component",
        ));
    }
    let is_loopback = match parsed.host() {
        Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(host)) => host.is_loopback(),
        Some(Host::Ipv6(host)) => host.is_loopback(),
        None => false,
    };
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
        return Err(ExchangeError::invalid_request(
            "issuer must use https, except http is allowed for loopback local development",
        ));
    }
    Ok(issuer.trim_end_matches('/').to_string())
}
