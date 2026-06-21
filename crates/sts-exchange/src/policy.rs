use std::collections::BTreeSet;

use crate::ExchangeError;
use sts_config::TargetPolicy;
use sts_core::ExchangeRequest;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningDecision {
    pub alg: String,
    pub pqc_fallback: bool,
    pub pqc_fallback_reason: Option<&'static str>,
}

pub fn resolve_target_for_request(
    request: &ExchangeRequest,
    target_policy: &TargetPolicy,
) -> Result<String, ExchangeError> {
    // RFC 8693 §2.2.2 assigns `invalid_target` to both audience and resource
    // target-service errors. Empty audience/resource values are target errors,
    // not generic parse failures.
    if request.audience.as_deref() == Some("") {
        return Err(ExchangeError::invalid_target("audience must not be empty"));
    }
    if request.resource.as_deref() == Some("") {
        return Err(ExchangeError::invalid_target("resource must not be empty"));
    }
    let target = sts_core::resolve_target(request.audience.as_deref(), request.resource.as_deref())
        .map_err(map_core_error)?;
    if target_policy.get(&target).is_none() {
        return Err(unknown_or_forbidden_target());
    }
    Ok(target)
}

pub fn signing_decision_for_target(
    target_policy: &TargetPolicy,
    target: &str,
    signer_alg: &str,
    pqc_preferred: bool,
    pqc_preferred_algs: &[String],
    allow_non_pqc: bool,
) -> Result<SigningDecision, ExchangeError> {
    // The minted-token signing algorithm is selected only from deployment-owned
    // STS/target policy. RFC 8693 form inputs do not negotiate or override it.
    let policy = target_policy.get(target).ok_or_else(unknown_or_forbidden_target)?;
    let alg = signer_alg.to_string();
    let alg_is_pqc = is_pqc_jws_alg(&alg);

    if !policy.accepted_token_signing_algs.is_empty()
        && !policy.accepted_token_signing_algs.contains(&alg)
    {
        return Err(ExchangeError::invalid_target(
            "target does not accept the configured token signing algorithm",
        ));
    }

    if policy.pqc_required && !alg_is_pqc {
        return Err(ExchangeError::invalid_target(
            "target requires PQC token signing but the runtime signer is non-PQC",
        ));
    }

    if pqc_preferred && alg_is_pqc && !pqc_preferred_algs.contains(&alg) {
        return Err(ExchangeError::invalid_target(
            "configured PQC token signing algorithm is not allowed by STS_PQC_PREFERRED_ALGS",
        ));
    }

    if pqc_preferred && !alg_is_pqc {
        if !allow_non_pqc {
            return Err(ExchangeError::invalid_target(
                "PQC token signing is preferred and non-PQC fallback is disabled",
            ));
        }
        // Non-PQC issuance under a PQC-preferred profile is observable by design;
        // this keeps fallback explicit and audit-visible instead of silent.
        return Ok(SigningDecision {
            alg,
            pqc_fallback: true,
            pqc_fallback_reason: Some("pqc_signer_not_selected"),
        });
    }

    Ok(SigningDecision { alg, pqc_fallback: false, pqc_fallback_reason: None })
}

pub fn resolve_scope_for_request(
    request: &ExchangeRequest,
    target_policy: &TargetPolicy,
    subject_scope: Option<&str>,
    subject_scp: Option<&serde_json::Value>,
    target: &str,
    subject_scope_bound_required: bool,
) -> Result<String, ExchangeError> {
    let policy = target_policy.get(target).ok_or_else(unknown_or_forbidden_target)?;
    let allowed = join_scopes(&policy.allowed_scopes);
    let default_scope = join_scopes(&policy.default_scopes);
    // RFC 8693 §2.1: `scope` is OPTIONAL. When omitted, fall back through
    // configured default scopes, then the target's allowed scopes.
    let requested_scope = request
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| (!default_scope.is_empty()).then_some(default_scope.as_str()))
        .or_else(|| (!allowed.is_empty()).then_some(allowed.as_str()));
    sts_core::downscope(
        requested_scope,
        &allowed,
        subject_scope_string(subject_scope, subject_scp)?.as_deref(),
        subject_scope_bound_required,
    )
    .map_err(map_core_error)
}

fn is_pqc_jws_alg(value: &str) -> bool {
    matches!(value, "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87")
}

fn subject_scope_string(
    subject_scope: Option<&str>,
    subject_scp: Option<&serde_json::Value>,
) -> Result<Option<String>, ExchangeError> {
    let mut scopes = BTreeSet::new();
    if let Some(scope) = subject_scope {
        scopes.extend(scope.split_whitespace().map(ToString::to_string));
    }
    match subject_scp {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(scope)) => {
            scopes.extend(scope.split_whitespace().map(ToString::to_string));
        }
        Some(serde_json::Value::Array(values)) => {
            for value in values {
                let Some(scope) = value.as_str() else {
                    return Err(ExchangeError::invalid_request("malformed scope claim"));
                };
                scopes.extend(scope.split_whitespace().map(ToString::to_string));
            }
        }
        Some(_) => return Err(ExchangeError::invalid_request("malformed scope claim")),
    }
    Ok((!scopes.is_empty()).then(|| join_scopes(&scopes)))
}

fn join_scopes(scopes: &BTreeSet<String>) -> String {
    scopes.iter().cloned().collect::<Vec<_>>().join(" ")
}

fn map_core_error(err: sts_core::CoreError) -> ExchangeError {
    match err.kind {
        sts_core::CoreErrorKind::InvalidRequest => ExchangeError::invalid_request(err.message),
        sts_core::CoreErrorKind::InvalidClient => ExchangeError::invalid_client(err.message),
        sts_core::CoreErrorKind::InvalidTarget => ExchangeError::invalid_target(err.message),
        sts_core::CoreErrorKind::InvalidScope => ExchangeError::invalid_scope(err.message),
    }
}

fn unknown_or_forbidden_target() -> ExchangeError {
    ExchangeError::invalid_target("requested target is unknown or not permitted")
}
