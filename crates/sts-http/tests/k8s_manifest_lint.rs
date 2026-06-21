//! Manifest-lint regression guard for issue #210.
//!
//! Not an RFC concern (RFC 8414 is silent on Kubernetes probes). This is an
//! operational-correctness guard: the k8s probes must target the dedicated
//! health routes added in #207 (`/livez`, `/readyz`), not functional endpoints
//! like `/jwks` or the discovery document, which return 200 from boot-loaded
//! state regardless of whether the pod can actually mint tokens.
//!
//! String-asserted on purpose: no YAML parser is a workspace dependency, and a
//! two-path regression does not justify adding one.

use std::fs;
use std::path::PathBuf;

fn deployment_manifest() -> Result<String, Box<dyn std::error::Error>> {
    // CARGO_MANIFEST_DIR = <workspace>/crates/sts-http ; climb two parents to root.
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .ok_or("workspace root above crates/sts-http")?
        .to_path_buf();
    let manifest = workspace_root.join("deploy/kubernetes/deployment.yaml");
    Ok(fs::read_to_string(&manifest)?)
}

/// Return the first `path:` value appearing under the given probe key, so the
/// assertion is bound to the right probe (liveness vs readiness).
fn probe_path(manifest: &str, probe_key: &str) -> Result<String, Box<dyn std::error::Error>> {
    let start = manifest
        .find(probe_key)
        .ok_or_else(|| format!("{probe_key} missing from deployment.yaml"))?;
    for line in manifest[start..].lines() {
        if let Some(rest) = line.trim().strip_prefix("path:") {
            return Ok(rest.trim().to_string());
        }
    }
    Err(format!("no path: under {probe_key}").into())
}

#[test]
fn readiness_probe_targets_readyz() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = deployment_manifest()?;
    assert_eq!(
        probe_path(&manifest, "readinessProbe:")?,
        "/readyz",
        "readinessProbe must hit the #207 /readyz gate, not a metadata route"
    );
    Ok(())
}

#[test]
fn liveness_probe_targets_livez() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = deployment_manifest()?;
    assert_eq!(
        probe_path(&manifest, "livenessProbe:")?,
        "/livez",
        "livenessProbe must hit the #207 /livez route, not /jwks"
    );
    Ok(())
}

#[test]
fn startup_probe_targets_readyz() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = deployment_manifest()?;
    assert_eq!(
        probe_path(&manifest, "startupProbe:")?,
        "/readyz",
        "startupProbe must hit /readyz so slow key/JWKS bootstrap does not trigger liveness restarts"
    );
    assert!(
        manifest.contains("failureThreshold: 30"),
        "startupProbe needs an explicit failure window for slow cryptographic startup"
    );
    Ok(())
}

#[test]
fn no_stale_probe_paths_remain() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = deployment_manifest()?;
    assert!(
        !manifest.contains("path: /jwks"),
        "/jwks must not be used as a probe target (returns 200 even when not mintable)"
    );
    assert!(
        !manifest.contains("path: /.well-known/oauth-authorization-server"),
        "metadata route must not be used as a probe target"
    );
    Ok(())
}

#[test]
fn pod_template_has_secret_revision_rollout_annotation() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = deployment_manifest()?;
    assert!(
        manifest.contains("qumint-sts.io/secret-revision:"),
        "key/JWKS Secret rotation must have an explicit Pod-template revision annotation"
    );
    Ok(())
}

#[test]
fn rollout_strategy_does_not_overlap_memory_backed_pods() -> Result<(), Box<dyn std::error::Error>>
{
    let manifest = deployment_manifest()?;
    assert!(manifest.contains("maxSurge: 0"), "rollouts must not surge extra STS pods");
    assert!(
        manifest.contains("maxUnavailable: 1"),
        "rollouts should stop the old single-replica pod before starting the replacement"
    );
    Ok(())
}

#[test]
fn pod_shutdown_has_explicit_drain_contract() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = deployment_manifest()?;
    assert!(
        manifest.contains("terminationGracePeriodSeconds: 60"),
        "pod termination grace must be explicit for in-flight exchange shutdown"
    );
    assert!(manifest.contains("preStop:"), "pod must include a preStop drain hook");
    assert!(
        manifest.contains(r#"command: ["/bin/sh", "-c", "sleep 5"]"#),
        "preStop hook should provide a short endpoint-drain delay"
    );
    Ok(())
}

#[test]
fn pod_topology_spread_avoids_single_node_colocation() -> Result<(), Box<dyn std::error::Error>> {
    let manifest = deployment_manifest()?;
    assert!(
        manifest.contains("topologySpreadConstraints:"),
        "multi-replica STS pods need a topology-spread scheduling contract"
    );
    assert!(
        manifest.contains("topologyKey: kubernetes.io/hostname"),
        "topology spread must be node-hostname scoped"
    );
    assert!(
        manifest.contains("whenUnsatisfiable: DoNotSchedule"),
        "HA-looking replicas must not silently co-locate when node spread is impossible"
    );
    Ok(())
}
