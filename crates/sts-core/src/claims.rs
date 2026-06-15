use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ConfirmationClaim {
    jkt: String,
}

/// The minted claim contract the STS must preserve.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintedClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub scope: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub act: Option<crate::ActClaim>,
    #[serde(
        default,
        rename = "cnf",
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_cnf_jkt",
        deserialize_with = "deserialize_cnf_jkt"
    )]
    pub cnf_jkt: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
}

impl MintedClaims {
    /// Build the minimal contract-bearing payload for a scoped token.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        iss: impl Into<String>,
        sub: impl Into<String>,
        aud: impl Into<String>,
        scope: impl Into<String>,
        iat: i64,
        exp: i64,
        jti: impl Into<String>,
        client_id: impl Into<String>,
    ) -> Self {
        Self {
            iss: iss.into(),
            sub: sub.into(),
            aud: aud.into(),
            scope: scope.into(),
            iat,
            exp,
            jti: jti.into(),
            client_id: client_id.into(),
            act: None,
            cnf_jkt: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
        }
    }
}

pub(crate) fn serialize_cnf_jkt<S>(value: &Option<String>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    value.as_ref().map(|jkt| ConfirmationClaim { jkt: jkt.clone() }).serialize(serializer)
}

pub(crate) fn deserialize_cnf_jkt<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<ConfirmationClaim>::deserialize(deserializer).map(|cnf| cnf.map(|value| value.jkt))
}
