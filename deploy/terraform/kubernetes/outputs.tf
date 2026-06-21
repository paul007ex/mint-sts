output "namespace" {
  description = "Namespace created by the module."
  value       = kubernetes_namespace_v1.this.metadata[0].name
}

output "deployment_name" {
  description = "Deployment resource name."
  value       = kubernetes_deployment_v1.this.metadata[0].name
}

output "config_map_name" {
  description = "ConfigMap resource name for non-secret runtime configuration."
  value       = kubernetes_config_map_v1.this.metadata[0].name
}

output "secret_name" {
  description = "Secret resource name for mounted key, JWKS, and Redis material."
  value       = kubernetes_secret_v1.this.metadata[0].name
}

output "service_account_name" {
  description = "ServiceAccount resource name. Token automount is disabled because the STS does not call the Kubernetes API."
  value       = kubernetes_service_account_v1.this.metadata[0].name
}

output "pod_disruption_budget_name" {
  description = "PodDisruptionBudget resource name for multi-replica deployments; null for single-replica reference deployments."
  value       = var.replicas > 1 ? kubernetes_pod_disruption_budget_v1.this[0].metadata[0].name : null
}

output "service_name" {
  description = "ClusterIP service name for qumint-sts."
  value       = kubernetes_service_v1.this.metadata[0].name
}

output "service_fqdn" {
  description = "In-cluster service DNS name."
  value       = "${kubernetes_service_v1.this.metadata[0].name}.${kubernetes_namespace_v1.this.metadata[0].name}.svc.cluster.local"
}

output "service_port" {
  description = "In-cluster HTTP service port."
  value       = 8888
}

output "cluster_base_url" {
  description = "In-cluster HTTP base URL. External clients must use ingress/TLS instead."
  value       = "http://${kubernetes_service_v1.this.metadata[0].name}.${kubernetes_namespace_v1.this.metadata[0].name}.svc.cluster.local:8888"
}

output "cluster_token_endpoint" {
  description = "In-cluster token endpoint for private callers inside the cluster."
  value       = "http://${kubernetes_service_v1.this.metadata[0].name}.${kubernetes_namespace_v1.this.metadata[0].name}.svc.cluster.local:8888/token"
}

output "ingress_url" {
  description = "External HTTPS ingress URL when ingress_host is set; null when ingress is disabled."
  value       = trimspace(var.ingress_host) == "" ? null : "https://${var.ingress_host}"
}

output "readiness_path" {
  description = "HTTP readiness-probe path (#207 /readyz gate)."
  value       = "/readyz"
}

output "liveness_path" {
  description = "HTTP liveness-probe path (#207 /livez)."
  value       = "/livez"
}

output "startup_path" {
  description = "HTTP startup-probe path (#207 /readyz gate)."
  value       = "/readyz"
}

output "jwks_path" {
  description = "HTTP JWKS publication path."
  value       = "/jwks"
}

output "replicas" {
  description = "Configured Deployment replica count."
  value       = var.replicas
}

output "sts_replay_backend" {
  description = "Configured STS replay backend."
  value       = var.sts_replay_backend
}

output "sts_revocation_backend" {
  description = "Configured STS revocation backend."
  value       = var.sts_revocation_backend
}

output "sts_redis_tls_required" {
  description = "Whether the rendered runtime config requires rediss:// Redis/Valkey transport."
  value       = var.sts_redis_url_scheme == "rediss"
}

output "secret_revision" {
  description = "Operator-owned secret revision applied to the Pod template."
  value       = var.sts_secret_revision
}
