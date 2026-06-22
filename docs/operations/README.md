# Operations Documentation

These pages describe how Mint STS should be run, validated, and integrated.

| Page | Status | Purpose |
| --- | --- | --- |
| [`production-runbook.md`](production-runbook.md) | Current | Startup invariants, alerts, rotation, incident response, evidence handling, rollback, and release/deploy gates. |
| [`docker-real-okta-runbook.md`](docker-real-okta-runbook.md) | Current | Local Docker image proof against a real Okta subject token using the redacted live harness. |
| [`agentgateway-sts-integration.md`](agentgateway-sts-integration.md) | Current contract | Gateway-driven token exchange contract for MCP/resource-server deployments. Mint STS remains the RFC 8693 token service. |
| [`release-security.md`](release-security.md) | Current | Release artifacts, SBOMs, checksums, attestations, and remaining release-trust work. |
| [`cloud-roadmap.md`](cloud-roadmap.md) | Roadmap tracker | Cloud deployment gaps and non-claims for shared state, KMS/HSM, registry publication, and reference deployments. |

Operational docs must distinguish local validation from release evidence. Real
tenant, Kubernetes, Terraform, registry, and gateway claims require external
evidence files; skipped gates are not passing gates.
