use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use crate::helpers::validate_issuer;
use crate::{
    ConfigError, ConfigErrorKind, ConfigSource, ImpersonationPolicy, ImpersonationPolicyEntry,
    ImpersonationSelector, TargetPolicy, TargetPolicyEntry, TrustedActorIssuer,
};

/// Load deployment-owned target policy data from env/file.
///
/// `TARGET_POLICY_JSON` wins over `TARGET_POLICY_FILE`. If neither is present,
/// the policy is empty and every target is rejected by the exchange layer.
pub fn load_target_policy_from_env() -> Result<TargetPolicy, ConfigError> {
    load_target_policy_from_source(&ConfigSource::from_env())
}

pub(crate) fn load_target_policy_from_source(
    source: &ConfigSource,
) -> Result<TargetPolicy, ConfigError> {
    let raw = source.get("TARGET_POLICY_JSON").map(ToString::to_string).or_else(|| {
        source.get("TARGET_POLICY_FILE").and_then(|path| fs::read_to_string(path).ok())
    });

    let Some(raw) = raw else {
        return Ok(TargetPolicy::empty());
    };

    let parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|err| {
        ConfigError::new(
            ConfigErrorKind::InvalidJson,
            Some("TARGET_POLICY_JSON".to_string()),
            format!("target policy JSON could not be parsed: {err}"),
        )
    })?;

    normalize_target_policy(&parsed)
}

fn normalize_target_policy(data: &serde_json::Value) -> Result<TargetPolicy, ConfigError> {
    let Some(map) = data.as_object() else {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidPolicy,
            Some("TARGET_POLICY_JSON".to_string()),
            "target policy must be a JSON object",
        ));
    };

    let mut targets = BTreeMap::new();
    for (aud, policy) in map {
        if aud.starts_with('_') {
            continue;
        }
        let Some(entry) = policy.as_object() else {
            return Err(ConfigError::new(
                ConfigErrorKind::InvalidPolicy,
                Some(aud.to_string()),
                "target policy entry must be an object",
            ));
        };
        let allowed_scopes = parse_scopes(
            aud,
            "allowed_scopes",
            entry.get("allowed_scopes").or_else(|| entry.get("scopes")),
        )?;
        let default_scopes = parse_scopes(aud, "default_scopes", entry.get("default_scopes"))?;
        let allowed_actors = parse_string_set(aud, "allowed_actors", entry.get("allowed_actors"))?;
        let allowed_clients =
            parse_string_set(aud, "allowed_clients", entry.get("allowed_clients"))?;
        let accepted_token_signing_algs = parse_string_set(
            aud,
            "accepted_token_signing_algs",
            entry.get("accepted_token_signing_algs"),
        )?;
        if accepted_token_signing_algs.iter().any(|alg| !sts_core::is_local_signing_alg(alg)) {
            return Err(ConfigError::new(
                ConfigErrorKind::InvalidPolicy,
                Some(aud.to_string()),
                "unsupported local algorithm in accepted_token_signing_algs",
            ));
        }
        let pqc_required = parse_policy_bool(aud, "pqc_required", entry.get("pqc_required"))?;
        let require_dpop = parse_policy_bool(aud, "require_dpop", entry.get("require_dpop"))?;
        targets.insert(
            aud.to_string(),
            TargetPolicyEntry {
                allowed_scopes,
                default_scopes,
                allowed_actors,
                allowed_clients,
                accepted_token_signing_algs,
                pqc_required,
                require_dpop,
            },
        );
    }

    Ok(TargetPolicy { targets })
}

pub(crate) fn normalize_impersonation_policy(
    data: &serde_json::Value,
) -> Result<ImpersonationPolicy, ConfigError> {
    let Some(map) = data.as_object() else {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidPolicy,
            Some("IMPERSONATION_POLICY_JSON".to_string()),
            "impersonation policy must be a JSON object",
        ));
    };

    let mut clients = BTreeMap::new();
    for (client_id, policy) in map {
        let Some(entry) = policy.as_object() else {
            return Err(ConfigError::new(
                ConfigErrorKind::InvalidPolicy,
                Some(client_id.to_string()),
                "impersonation policy entry must be an object",
            ));
        };
        let targets = parse_impersonation_selector(client_id, "targets", entry.get("targets"))?;
        let subjects = parse_impersonation_selector(client_id, "subjects", entry.get("subjects"))?;
        clients.insert(client_id.to_string(), ImpersonationPolicyEntry { targets, subjects });
    }
    Ok(ImpersonationPolicy { clients })
}

pub(crate) fn parse_impersonation_policy(
    source: &ConfigSource,
) -> Result<ImpersonationPolicy, ConfigError> {
    let Some(raw) =
        source.get("IMPERSONATION_POLICY_JSON").map(str::trim).filter(|value| !value.is_empty())
    else {
        return Ok(ImpersonationPolicy::default());
    };
    let parsed: serde_json::Value = serde_json::from_str(raw).map_err(|err| {
        ConfigError::new(
            ConfigErrorKind::InvalidJson,
            Some("IMPERSONATION_POLICY_JSON".to_string()),
            format!("impersonation policy JSON could not be parsed: {err}"),
        )
    })?;
    normalize_impersonation_policy(&parsed)
}

pub(crate) fn parse_trusted_actor_issuers(
    source: &ConfigSource,
) -> Result<BTreeMap<String, TrustedActorIssuer>, ConfigError> {
    let Some(raw) =
        source.get("TRUSTED_ACTOR_ISSUERS_JSON").map(str::trim).filter(|value| !value.is_empty())
    else {
        return Ok(BTreeMap::new());
    };
    let parsed: serde_json::Value = serde_json::from_str(raw).map_err(|err| {
        ConfigError::new(
            ConfigErrorKind::InvalidJson,
            Some("TRUSTED_ACTOR_ISSUERS_JSON".to_string()),
            format!("trusted actor issuers JSON could not be parsed: {err}"),
        )
    })?;
    normalize_trusted_actor_issuers(&parsed)
}

fn normalize_trusted_actor_issuers(
    data: &serde_json::Value,
) -> Result<BTreeMap<String, TrustedActorIssuer>, ConfigError> {
    let Some(map) = data.as_object() else {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidPolicy,
            Some("TRUSTED_ACTOR_ISSUERS_JSON".to_string()),
            "trusted actor issuers policy must be a JSON object",
        ));
    };
    let mut issuers = BTreeMap::new();
    for (raw_issuer, policy) in map {
        let issuer = validate_issuer(raw_issuer, "TRUSTED_ACTOR_ISSUERS_JSON")?;
        let Some(entry) = policy.as_object() else {
            return Err(ConfigError::new(
                ConfigErrorKind::InvalidPolicy,
                Some(raw_issuer.to_string()),
                "trusted actor issuer entry must be an object",
            ));
        };
        let allowed_actor_subjects = parse_required_string_set(
            raw_issuer,
            "allowed_actor_subjects",
            entry.get("allowed_actor_subjects"),
        )?;
        let allowed_kids =
            parse_required_string_set(raw_issuer, "allowed_kids", entry.get("allowed_kids"))?;
        let require_subject_binding = match entry.get("require_subject_binding") {
            Some(value) => value.as_bool().ok_or_else(|| {
                ConfigError::new(
                    ConfigErrorKind::InvalidPolicy,
                    Some(raw_issuer.to_string()),
                    "require_subject_binding must be a boolean",
                )
            })?,
            None => true,
        };
        issuers.insert(
            issuer.clone(),
            TrustedActorIssuer {
                issuer,
                allowed_actor_subjects,
                allowed_kids,
                require_subject_binding,
            },
        );
    }
    Ok(issuers)
}

fn parse_impersonation_selector(
    client_id: &str,
    field: &str,
    value: Option<&serde_json::Value>,
) -> Result<ImpersonationSelector, ConfigError> {
    let Some(value) = value else {
        return Ok(ImpersonationSelector::Values(BTreeSet::new()));
    };
    if value.as_str() == Some("*") {
        return Ok(ImpersonationSelector::Any);
    }
    let Some(values) = value.as_array() else {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidPolicy,
            Some(client_id.to_string()),
            format!("impersonation policy {field} must be a JSON array of strings or \"*\""),
        ));
    };
    if values.len() == 1 && values[0].as_str().is_some_and(|value| value.trim() == "*") {
        return Ok(ImpersonationSelector::Any);
    }
    let mut parsed = BTreeSet::new();
    for item in values {
        let Some(item) = item.as_str() else {
            return Err(ConfigError::new(
                ConfigErrorKind::InvalidPolicy,
                Some(client_id.to_string()),
                format!("impersonation policy {field} must contain only strings"),
            ));
        };
        parsed.insert(item.to_string());
    }
    Ok(ImpersonationSelector::Values(parsed))
}

fn parse_scopes(
    aud: &str,
    key: &str,
    value: Option<&serde_json::Value>,
) -> Result<BTreeSet<String>, ConfigError> {
    let Some(value) = value else {
        return Ok(BTreeSet::new());
    };
    let Some(arr) = value.as_array() else {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidPolicy,
            Some(aud.to_string()),
            format!("{key} must be a JSON array of strings"),
        ));
    };
    let mut scopes = BTreeSet::new();
    for scope in arr {
        let Some(scope) = scope.as_str() else {
            return Err(ConfigError::new(
                ConfigErrorKind::InvalidPolicy,
                Some(aud.to_string()),
                format!("{key} must contain only strings"),
            ));
        };
        scopes.insert(scope.to_string());
    }
    Ok(scopes)
}

fn parse_string_set(
    aud: &str,
    key: &str,
    value: Option<&serde_json::Value>,
) -> Result<BTreeSet<String>, ConfigError> {
    let Some(value) = value else {
        return Ok(BTreeSet::new());
    };
    let Some(arr) = value.as_array() else {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidPolicy,
            Some(aud.to_string()),
            format!("{key} must be a JSON array of strings"),
        ));
    };
    let mut values = BTreeSet::new();
    for item in arr {
        let Some(item) = item.as_str() else {
            return Err(ConfigError::new(
                ConfigErrorKind::InvalidPolicy,
                Some(aud.to_string()),
                format!("{key} must contain only strings"),
            ));
        };
        let item = item.trim();
        if item.is_empty() {
            return Err(ConfigError::new(
                ConfigErrorKind::InvalidPolicy,
                Some(aud.to_string()),
                format!("{key} must not contain empty strings"),
            ));
        }
        values.insert(item.to_string());
    }
    Ok(values)
}

fn parse_required_string_set(
    aud: &str,
    key: &str,
    value: Option<&serde_json::Value>,
) -> Result<BTreeSet<String>, ConfigError> {
    let values = parse_string_set(aud, key, value)?;
    if values.is_empty() {
        return Err(ConfigError::new(
            ConfigErrorKind::InvalidPolicy,
            Some(aud.to_string()),
            format!("{key} must contain at least one value"),
        ));
    }
    Ok(values)
}

fn parse_policy_bool(
    aud: &str,
    key: &str,
    value: Option<&serde_json::Value>,
) -> Result<bool, ConfigError> {
    let Some(value) = value else {
        return Ok(false);
    };
    value.as_bool().ok_or_else(|| {
        ConfigError::new(
            ConfigErrorKind::InvalidPolicy,
            Some(aud.to_string()),
            format!("{key} must be a boolean"),
        )
    })
}
