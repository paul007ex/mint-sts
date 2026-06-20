use super::*;

pub(crate) fn resolve_target_for_request(
    request: &ExchangeRequest,
    state: &HttpState,
) -> Result<String, HttpError> {
    // #161: RFC 8693 §2.2.2 assigns `invalid_target` to both audience and resource
    // target-service errors. An empty audience is the same class of empty-target
    // condition as an empty resource and must use the same code.
    if request.audience.as_deref() == Some("") {
        return Err(HttpError::invalid_target("audience must not be empty"));
    }
    if request.resource.as_deref() == Some("") {
        return Err(HttpError::invalid_target("resource must not be empty"));
    }
    let target = resolve_target(request.audience.as_deref(), request.resource.as_deref())
        .map_err(map_core_error)?;
    if state.config.target_policy.get(&target).is_none() {
        return Err(HttpError::invalid_target(format!("unknown/forbidden target {target:?}")));
    }
    Ok(target)
}

pub(super) fn signing_decision_for_target(
    state: &HttpState,
    target: &str,
) -> Result<SigningDecision, HttpError> {
    // The minted-token signing algorithm is selected only from deployment-owned
    // STS/target policy. RFC 8693 form inputs do not negotiate or override it.
    let policy =
        state.config.target_policy.get(target).ok_or_else(|| {
            HttpError::invalid_target(format!("unknown/forbidden target {target:?}"))
        })?;
    let alg = state.signer.alg().to_string();
    let alg_is_pqc = is_pqc_jws_alg(&alg);

    if !policy.accepted_token_signing_algs.is_empty()
        && !policy.accepted_token_signing_algs.contains(&alg)
    {
        return Err(HttpError::invalid_target(
            "target does not accept the configured token signing algorithm",
        ));
    }

    if policy.pqc_required && !alg_is_pqc {
        return Err(HttpError::invalid_target(
            "target requires PQC token signing but the runtime signer is non-PQC",
        ));
    }

    if state.config.pqc_preferred && alg_is_pqc && !state.config.pqc_preferred_algs.contains(&alg) {
        return Err(HttpError::invalid_target(
            "configured PQC token signing algorithm is not allowed by STS_PQC_PREFERRED_ALGS",
        ));
    }

    if state.config.pqc_preferred && !alg_is_pqc {
        if !state.config.allow_non_pqc {
            return Err(HttpError::invalid_target(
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

pub(super) fn resolve_scope_for_request(
    request: &ExchangeRequest,
    state: &HttpState,
    subject_claims: &SubjectTokenClaims,
    target: &str,
) -> Result<String, HttpError> {
    let policy =
        state.config.target_policy.get(target).ok_or_else(|| {
            HttpError::invalid_target(format!("unknown/forbidden target {target:?}"))
        })?;
    let allowed = join_scopes(&policy.allowed_scopes);
    let default_scope = join_scopes(&policy.default_scopes);
    // RFC 8693 §2.1: `scope` is OPTIONAL. When the client omits it, the AS issues
    // for its default scope for the target — it MUST NOT reject. Fallback chain
    // (#158): explicit request → configured default_scopes → the target's
    // allowed_scopes (the AS's default grant for that target). Previously, a
    // target with allowed_scopes but no default_scopes left requested_scope=None,
    // which downscoped to empty and errored invalid_scope on a spec-legal request.
    let requested_scope = request
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| (!default_scope.is_empty()).then_some(default_scope.as_str()))
        .or_else(|| (!allowed.is_empty()).then_some(allowed.as_str()));
    downscope(
        requested_scope,
        &allowed,
        subject_scope_string(subject_claims)?.as_deref(),
        state.config.subject_scope_bound_required,
    )
    .map_err(map_core_error)
}

fn subject_scope_string(claims: &SubjectTokenClaims) -> Result<Option<String>, HttpError> {
    let mut scopes = BTreeSet::new();
    if let Some(scope) = &claims.scope {
        scopes.extend(scope.split_whitespace().map(ToString::to_string));
    }
    match &claims.scp {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::String(scope)) => {
            scopes.extend(scope.split_whitespace().map(ToString::to_string));
        }
        Some(serde_json::Value::Array(values)) => {
            for value in values {
                let Some(scope) = value.as_str() else {
                    return Err(HttpError::invalid_request("malformed scope claim"));
                };
                scopes.extend(scope.split_whitespace().map(ToString::to_string));
            }
        }
        Some(_) => return Err(HttpError::invalid_request("malformed scope claim")),
    }
    Ok((!scopes.is_empty()).then(|| join_scopes(&scopes)))
}

fn map_core_error(err: sts_core::CoreError) -> HttpError {
    match err.kind {
        sts_core::CoreErrorKind::InvalidRequest => HttpError::invalid_request(err.message),
        sts_core::CoreErrorKind::InvalidClient => HttpError::invalid_client(err.message),
        sts_core::CoreErrorKind::InvalidTarget => HttpError::invalid_target(err.message),
        sts_core::CoreErrorKind::InvalidScope => HttpError::invalid_scope(err.message),
    }
}
