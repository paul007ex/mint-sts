use crate::ExchangeError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StsEndpoints {
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub introspection_endpoint: String,
    pub revocation_endpoint: String,
}

impl StsEndpoints {
    pub fn for_issuer(issuer: &str) -> Result<Self, ExchangeError> {
        let issuer = sts_config::normalize_issuer(issuer)
            .map_err(|err| ExchangeError::invalid_request(err.message))?;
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
