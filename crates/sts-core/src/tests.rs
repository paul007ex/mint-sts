use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn resolve_target_accepts_matching_audience_and_resource() -> TestResult {
    assert_eq!(resolve_target(Some("api://chat-mcp"), Some("api://chat-mcp"))?, "api://chat-mcp");
    Ok(())
}

#[test]
fn resolve_target_rejects_mismatched_audience_and_resource() {
    let err = resolve_target(Some("api://chat-mcp"), Some("api://other")).unwrap_err();
    assert_eq!(err.kind, CoreErrorKind::InvalidTarget);
}

#[test]
fn resolve_target_rejects_relative_resource() {
    let err = resolve_target(None, Some("logical-name")).unwrap_err();
    assert_eq!(err.kind, CoreErrorKind::InvalidTarget);
}

#[test]
fn downscope_intersects_requested_target_and_subject() -> TestResult {
    let out = downscope(
        Some("chat.read chat.write"),
        "chat.read chat.admin",
        Some("chat.read profile"),
        false,
    )?;
    assert_eq!(out, "chat.read");
    Ok(())
}

#[test]
fn downscope_default_preserves_target_scopes_for_oidc_only_subject_scopes() -> TestResult {
    let out = downscope(
        Some("chat.read"),
        "chat.read chat.admin",
        Some("offline_access profile openid email"),
        false,
    )?;
    assert_eq!(out, "chat.read");
    Ok(())
}

#[test]
fn downscope_strict_requires_subject_tool_scope_overlap() {
    let err = downscope(
        Some("chat.read"),
        "chat.read chat.admin",
        Some("offline_access profile openid email"),
        true,
    )
    .unwrap_err();
    assert_eq!(err.kind, CoreErrorKind::InvalidScope);
}

#[test]
fn downscope_requires_some_scope_to_remain() {
    let err = downscope(Some("chat.write"), "chat.read", None, false).unwrap_err();
    assert_eq!(err.kind, CoreErrorKind::InvalidScope);
}

#[test]
fn downscope_absent_scope_falls_back_to_target_default() -> TestResult {
    // RFC 8693 §2.1 classifies the request `scope` as OPTIONAL "as defined in
    // Section 3.3 of [RFC6749]". RFC 6749 §3.3 (incorporated by reference):
    // when the client omits `scope`, the AS MUST process the request using a
    // pre-defined default value. An absent (None) scope must therefore fall
    // back to the target default, not be rejected as invalid_scope. (#158)
    let out = downscope(None, "chat.read chat.admin", None, false)?;
    assert_eq!(out, "chat.read chat.admin");
    Ok(())
}

#[test]
fn downscope_absent_scope_default_still_bounded_by_subject() -> TestResult {
    // Absent scope defaults to target_allowed, but the subject bound still
    // narrows it where the subject and target overlap. (#158)
    let out = downscope(None, "chat.read chat.admin", Some("chat.read profile"), false)?;
    assert_eq!(out, "chat.read");
    Ok(())
}

#[test]
fn downscope_present_but_empty_scope_is_still_invalid() {
    // Distinguish absent (None → default) from present-but-empty
    // (Some("") / whitespace). An explicitly empty requested scope is not the
    // same as omitting the parameter and must still fail closed. (#158)
    let err = downscope(Some("   "), "chat.read chat.admin", None, false).unwrap_err();
    assert_eq!(err.kind, CoreErrorKind::InvalidScope);
}

#[test]
fn build_act_nests_prior_chain() {
    let prior = build_act("gateway", None);
    let act = build_act("agent", Some(prior));
    assert_eq!(act.sub, "agent");
    assert_eq!(act.act.as_ref().map(|nested| nested.sub.as_str()), Some("gateway"));
}

#[test]
fn payload_serializes_as_expected_shape() -> TestResult {
    let payload = build_scoped_payload(
        "https://sts.example/",
        "user@example.com",
        "api://chat-mcp",
        "chat.read",
        1,
        2,
        "jti-1",
        "chat-mcp",
        Some(build_act("chat-mcp", None)),
        Some("thumbprint".to_string()),
    );
    let value = serde_json::to_value(&payload)?;
    assert_eq!(value["sub"], "user@example.com");
    assert_eq!(value["act"]["sub"], "chat-mcp");
    assert!(value["act"].get("iss").is_none());
    assert!(value["act"].get("act").is_none());
    assert_eq!(value["client_id"], "chat-mcp");
    assert_eq!(value["cnf"]["jkt"], "thumbprint");
    Ok(())
}

#[test]
fn payload_omits_absent_optional_claims() -> TestResult {
    let payload = build_scoped_payload(
        "https://sts.example/",
        "user@example.com",
        "api://chat-mcp",
        "chat.read",
        1,
        2,
        "jti-1",
        "chat-mcp",
        None,
        None,
    );
    let value = serde_json::to_value(&payload)?;
    assert!(value.get("act").is_none());
    assert!(value.get("cnf").is_none());
    assert!(value.get("auth_time").is_none());
    assert!(value.get("acr").is_none());
    assert!(value.get("amr").is_none());
    Ok(())
}

#[test]
fn payload_deserializes_cnf_jkt_wire_shape() -> TestResult {
    let value = serde_json::json!({
        "iss": "https://sts.example/",
        "sub": "user@example.com",
        "aud": "api://chat-mcp",
        "scope": "chat.read",
        "iat": 1,
        "exp": 2,
        "jti": "jti-1",
        "client_id": "chat-mcp",
        "cnf": { "jkt": "thumbprint" }
    });
    let claims: MintedClaims = serde_json::from_value(value)?;
    assert_eq!(claims.cnf_jkt.as_deref(), Some("thumbprint"));
    Ok(())
}
