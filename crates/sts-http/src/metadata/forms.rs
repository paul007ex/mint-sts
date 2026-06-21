use super::*;
use std::collections::BTreeSet;

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct TokenForm {
    grant_type: Option<String>,
    subject_token: Option<String>,
    subject_token_type: Option<String>,
    actor_token: Option<String>,
    actor_token_type: Option<String>,
    pub(crate) empty_actor_token_supplied: bool,
    audience: Option<String>,
    resource: Option<String>,
    scope: Option<String>,
    requested_token_type: Option<String>,
    client_id: Option<String>,
    client_assertion: Option<String>,
    client_assertion_type: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct OnlineTokenForm {
    pub(crate) token: Option<String>,
    pub(crate) token_type_hint: Option<String>,
    pub(crate) client_id: Option<String>,
    pub(crate) client_assertion: Option<String>,
    pub(crate) client_assertion_type: Option<String>,
}

impl TokenForm {
    pub(crate) fn into_exchange_request(self) -> ExchangeRequest {
        ExchangeRequest {
            grant_type: self.grant_type.unwrap_or_default(),
            subject_token: self.subject_token.unwrap_or_default(),
            subject_token_type: self.subject_token_type.unwrap_or_default(),
            actor_token: self.actor_token,
            actor_token_type: self.actor_token_type,
            audience: self.audience,
            resource: self.resource,
            scope: self.scope,
            requested_token_type: self.requested_token_type,
            client_id: self.client_id,
            client_assertion: self.client_assertion,
            client_assertion_type: self.client_assertion_type,
        }
    }
}

pub(crate) fn parse_token_form(headers: &HeaderMap, body: &[u8]) -> Result<TokenForm, HttpError> {
    require_form_urlencoded(headers)?;
    reject_authorization_header_client_auth(headers)?;
    let pairs = url::form_urlencoded::parse(body).into_owned().collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    let mut form = TokenForm::default();
    for (key, value) in pairs {
        if !is_recognized_token_form_key(&key) {
            continue;
        }
        if !seen.insert(key.clone()) {
            if matches!(key.as_str(), "audience" | "resource") {
                return Err(HttpError::invalid_target(format!(
                    "multiple {key} values are not supported; send one target"
                )));
            }
            return Err(HttpError::invalid_request(format!(
                "parameter {key:?} is included more than once"
            )));
        }
        assign_token_form_value(&mut form, &key, value);
    }
    Ok(form)
}

fn is_recognized_token_form_key(key: &str) -> bool {
    matches!(
        key,
        "grant_type"
            | "subject_token"
            | "subject_token_type"
            | "actor_token"
            | "actor_token_type"
            | "audience"
            | "resource"
            | "scope"
            | "requested_token_type"
            | "client_id"
            | "client_assertion"
            | "client_assertion_type"
    )
}

pub(crate) fn parse_online_token_form(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<OnlineTokenForm, HttpError> {
    require_form_urlencoded(headers)?;
    reject_authorization_header_client_auth(headers)?;
    let pairs = url::form_urlencoded::parse(body).into_owned().collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    let mut form = OnlineTokenForm::default();
    for (key, value) in pairs {
        if is_online_token_param(&key) && !seen.insert(key.clone()) {
            return Err(HttpError::invalid_request(format!(
                "parameter {key:?} is included more than once"
            )));
        }
        assign_online_token_form_value(&mut form, &key, value);
    }
    Ok(form)
}

fn is_online_token_param(key: &str) -> bool {
    matches!(
        key,
        "token" | "token_type_hint" | "client_id" | "client_assertion" | "client_assertion_type"
    )
}

fn require_form_urlencoded(headers: &HeaderMap) -> Result<(), HttpError> {
    let content_type =
        headers.get(CONTENT_TYPE).and_then(|value| value.to_str().ok()).unwrap_or("");
    let media_type = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if media_type != "application/x-www-form-urlencoded" {
        return Err(HttpError::invalid_request(
            "Content-Type must be application/x-www-form-urlencoded",
        ));
    }
    Ok(())
}

fn reject_authorization_header_client_auth(headers: &HeaderMap) -> Result<(), HttpError> {
    let Some(value) = headers.get(AUTHORIZATION) else {
        return Ok(());
    };
    let authorization = value.to_str().unwrap_or("");
    let scheme = authorization.split_whitespace().next().unwrap_or("Basic");
    let challenge = if scheme.eq_ignore_ascii_case("basic") { "Basic" } else { scheme };
    Err(HttpError::unsupported_authorization_client_auth(challenge))
}

fn assign_token_form_value(form: &mut TokenForm, key: &str, value: String) {
    match key {
        "grant_type" => form.grant_type = non_empty_form_value(value),
        "subject_token" => form.subject_token = non_empty_form_value(value),
        "subject_token_type" => form.subject_token_type = non_empty_form_value(value),
        "actor_token" => {
            if value.is_empty() {
                form.empty_actor_token_supplied = true;
                form.actor_token = None;
            } else {
                form.actor_token = Some(value);
            }
        }
        "actor_token_type" => form.actor_token_type = non_empty_form_value(value),
        "audience" => form.audience = non_empty_form_value(value),
        "resource" => form.resource = non_empty_form_value(value),
        "scope" => form.scope = non_empty_form_value(value),
        "requested_token_type" => form.requested_token_type = non_empty_form_value(value),
        "client_id" => form.client_id = non_empty_form_value(value),
        "client_assertion" => form.client_assertion = non_empty_form_value(value),
        "client_assertion_type" => form.client_assertion_type = non_empty_form_value(value),
        _ => {}
    }
}

fn assign_online_token_form_value(form: &mut OnlineTokenForm, key: &str, value: String) {
    match key {
        "token" => form.token = non_empty_form_value(value),
        "token_type_hint" => form.token_type_hint = non_empty_form_value(value),
        "client_id" => form.client_id = non_empty_form_value(value),
        "client_assertion" => form.client_assertion = non_empty_form_value(value),
        "client_assertion_type" => form.client_assertion_type = non_empty_form_value(value),
        _ => {}
    }
}

fn non_empty_form_value(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

pub(crate) fn required_online_token(
    form: &OnlineTokenForm,
    max_token_len: usize,
) -> Result<&str, HttpError> {
    let token = form
        .token
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| HttpError::invalid_request("token is required"))?;
    if token.len() > max_token_len {
        return Err(HttpError::invalid_request("token too large"));
    }
    Ok(token)
}
