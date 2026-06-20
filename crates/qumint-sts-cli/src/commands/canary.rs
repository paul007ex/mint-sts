pub(crate) fn render_canary_config_status_from_env() -> String {
    let present = |key: &str| std::env::var_os(key).is_some_and(|value| !value.is_empty());
    render_canary_config_status(present)
}

pub(crate) fn render_canary_config_status<F>(present: F) -> String
where
    F: Fn(&str) -> bool,
{
    let mut missing = Vec::new();
    for name in [
        "CANARY_STS_BASE_URL",
        "CANARY_IDP_ISSUER",
        "CANARY_EXPECTED_SUBJECT_AUD",
        "CANARY_TARGET_AUDIENCE",
        "CANARY_TARGET_SCOPE",
        "CANARY_ACTOR_ID",
    ] {
        if !present(name) {
            missing.push(name.to_string());
        }
    }
    if !present("CANARY_SUBJECT_TOKEN") && !present("CANARY_SUBJECT_TOKEN_FILE") {
        missing.push("CANARY_SUBJECT_TOKEN or CANARY_SUBJECT_TOKEN_FILE".to_string());
    }
    if !present("CANARY_ACTOR_PRIVATE_JWK") && !present("CANARY_ACTOR_PRIVATE_JWK_FILE") {
        missing.push("CANARY_ACTOR_PRIVATE_JWK or CANARY_ACTOR_PRIVATE_JWK_FILE".to_string());
    }

    if missing.is_empty() {
        "canary_status=configured\nnetwork=disabled\n".to_string()
    } else {
        format!("canary_status=not_configured\nmissing={}\n", missing.join(","))
    }
}
