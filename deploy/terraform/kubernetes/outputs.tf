output "namespace" {
  description = "Namespace created by the module."
  value       = kubernetes_namespace_v1.this.metadata[0].name
}

output "service_name" {
  description = "ClusterIP service name for qumint-sts."
  value       = kubernetes_service_v1.this.metadata[0].name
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
