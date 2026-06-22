variable "namespace" {
  description = "Kubernetes namespace for mint-sts."
  type        = string
  default     = "mint-sts"
}

variable "name" {
  description = "Base Kubernetes resource name."
  type        = string
  default     = "mint-sts"
}

variable "image" {
  description = "Container image for sts-cli serve."
  type        = string
  default     = "mint-sts:local"
}

variable "kubernetes_config_path" {
  description = "Path to the kubeconfig file Terraform must use. Required to avoid the Kubernetes provider falling back to localhost:80."
  type        = string

  validation {
    condition     = trimspace(var.kubernetes_config_path) != ""
    error_message = "kubernetes_config_path must be set explicitly, for example -var='kubernetes_config_path=$HOME/.kube/config'."
  }
}

variable "kubernetes_config_context" {
  description = "Optional kubeconfig context name Terraform should use."
  type        = string
  default     = ""
}

variable "replicas" {
  description = "Replica count. Values greater than 1 require Redis replay and revocation backends."
  type        = number
  default     = 1

  validation {
    condition     = var.replicas >= 1 && (var.replicas == 1 || (var.sts_replay_backend == "redis" && var.sts_revocation_backend == "redis"))
    error_message = "replicas > 1 requires sts_replay_backend=redis and sts_revocation_backend=redis."
  }
}

variable "idp_issuer" {
  description = "OIDC issuer that signs subject tokens."
  type        = string
}

variable "expected_subject_aud" {
  description = "Expected audience on incoming subject tokens."
  type        = string
}

variable "sts_issuer" {
  description = "Public HTTPS issuer URL for this STS. Do not use in-cluster http service names."
  type        = string

  validation {
    condition     = can(regex("^https://", var.sts_issuer))
    error_message = "sts_issuer must be an HTTPS public issuer URL. The runtime rejects non-loopback HTTP issuers."
  }
}

variable "actor_ids" {
  description = "Comma-separated actor identities accepted by this deployment."
  type        = string
}

variable "client_ids" {
  description = "Comma-separated OAuth client identities accepted by this deployment."
  type        = string
}

variable "gateway_actor_id" {
  description = "Actor identity used by this gateway deployment for signing/audit context."
  type        = string
}

variable "sts_signing_kid" {
  description = "Active STS signing key identifier published in STS-issued tokens."
  type        = string
}

variable "sts_secret_revision" {
  description = "Opaque operator-owned revision for mounted STS key/JWKS secrets. Change this value whenever mounted secret material changes to force a Pod rollout."
  type        = string

  validation {
    condition     = trimspace(var.sts_secret_revision) != ""
    error_message = "sts_secret_revision must be non-empty and must change when STS key/JWKS secrets rotate."
  }
}

variable "sts_signing_alg" {
  description = "STS signing algorithm for the mounted signing key."
  type        = string

  validation {
    condition     = contains(["RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], var.sts_signing_alg)
    error_message = "sts_signing_alg must be one of RS256, ML-DSA-44, ML-DSA-65, or ML-DSA-87."
  }
}

variable "sts_pqc_preferred" {
  description = "Whether STS-issued tokens prefer PQC signing algorithms."
  type        = bool
}

variable "sts_allow_non_pqc" {
  description = "Whether non-PQC STS signing is allowed when PQC is preferred or unavailable."
  type        = bool

  validation {
    condition     = var.sts_signing_alg != "RS256" || var.sts_allow_non_pqc
    error_message = "sts_allow_non_pqc must be true when sts_signing_alg=RS256."
  }
}

variable "sts_inbound_pqc_preferred" {
  description = "Whether inbound subject/actor/client assertions prefer PQC algorithms."
  type        = bool
}

variable "sts_allow_non_pqc_inbound" {
  description = "Whether non-PQC inbound assertions are allowed."
  type        = bool
}

variable "sts_inbound_assertion_algs" {
  description = "Comma-separated inbound assertion algorithms accepted by the deployment."
  type        = string

  validation {
    condition     = !contains([for alg in split(",", var.sts_inbound_assertion_algs) : trimspace(alg)], "RS256") || var.sts_allow_non_pqc_inbound
    error_message = "sts_allow_non_pqc_inbound must be true when sts_inbound_assertion_algs includes RS256."
  }
}

variable "sts_subject_token_signing_algs" {
  description = "Comma-separated subject-token JWS algorithms accepted from the configured IdP."
  type        = string

  validation {
    condition     = !contains([for alg in split(",", var.sts_subject_token_signing_algs) : trimspace(alg)], "RS256") || var.sts_allow_non_pqc_inbound
    error_message = "sts_allow_non_pqc_inbound must be true when sts_subject_token_signing_algs includes RS256."
  }
}

variable "sts_signing_provider" {
  description = "Signing provider used by this reference module. The current module mounts a file-backed signing key."
  type        = string

  validation {
    condition     = var.sts_signing_provider == "file"
    error_message = "This reference module currently supports sts_signing_provider=file only."
  }
}

variable "token_exchange_mode" {
  description = "Token exchange mode enabled for this deployment."
  type        = string

  validation {
    condition     = contains(["delegation", "impersonation", "both"], var.token_exchange_mode)
    error_message = "token_exchange_mode must be delegation, impersonation, or both."
  }
}

variable "client_auth_policy" {
  description = "Client authentication policy for token exchange."
  type        = string

  validation {
    condition     = contains(["auto", "actor_token_allowed", "private_key_jwt_required"], var.client_auth_policy)
    error_message = "client_auth_policy must be auto, actor_token_allowed, or private_key_jwt_required."
  }
}

variable "sts_replay_backend" {
  description = "Replay backend for this reference deployment."
  type        = string

  validation {
    condition     = contains(["memory", "redis"], var.sts_replay_backend)
    error_message = "sts_replay_backend must be memory or redis."
  }
}

variable "sts_revocation_backend" {
  description = "Revocation backend for this reference deployment."
  type        = string

  validation {
    condition     = contains(["memory", "redis"], var.sts_revocation_backend)
    error_message = "sts_revocation_backend must be memory or redis."
  }
}

variable "sts_redis_url" {
  description = "Redis/Valkey URL for shared replay and revocation state. Required when either shared-state backend is redis. Use rediss:// for production managed Redis/Valkey; provide from sensitive tfvars or a secret manager."
  type        = string
  sensitive   = true
  default     = ""

  validation {
    condition = (
      (var.sts_replay_backend != "redis" && var.sts_revocation_backend != "redis") ||
      trimspace(var.sts_redis_url) != ""
    )
    error_message = "sts_redis_url must be set when redis backends are enabled."
  }
}

variable "sts_redis_allow_plaintext" {
  description = "Allow plaintext redis:// for local validation. Keep false for production managed Redis/Valkey."
  type        = bool
  default     = false
}

variable "sts_redis_url_scheme" {
  description = "Non-sensitive declaration of the Redis/Valkey URL scheme. Use rediss for production; redis requires sts_redis_allow_plaintext=true and is local-only. The runtime still validates the actual secret URL."
  type        = string
  default     = "rediss"

  validation {
    condition = (
      (var.sts_replay_backend != "redis" && var.sts_revocation_backend != "redis") ||
      var.sts_redis_url_scheme == "rediss" ||
      (var.sts_redis_allow_plaintext && var.sts_redis_url_scheme == "redis")
    )
    error_message = "sts_redis_url_scheme must be rediss for redis backends. Set sts_redis_allow_plaintext=true only for local redis validation."
  }
}

variable "sts_redis_tls_ca_pem" {
  description = "Optional Redis/Valkey TLS root CA PEM. Provide from a secret manager when the endpoint is signed by a private CA."
  type        = string
  sensitive   = true
  default     = ""
}

variable "sts_redis_tls_client_cert_pem" {
  description = "Optional Redis/Valkey mTLS client certificate PEM. Must be set together with sts_redis_tls_client_key_pem."
  type        = string
  sensitive   = true
  default     = ""
}

variable "sts_redis_tls_client_key_pem" {
  description = "Optional Redis/Valkey mTLS client private key PEM. Must be set together with sts_redis_tls_client_cert_pem."
  type        = string
  sensitive   = true
  default     = ""
}

variable "sts_redis_key_prefix" {
  description = "Deployment-owned Redis key namespace for STS replay and revocation keys."
  type        = string
  default     = ""

  validation {
    condition = (
      (var.sts_replay_backend != "redis" && var.sts_revocation_backend != "redis") ||
      (
        length(trimspace(var.sts_redis_key_prefix)) >= 1 &&
        length(trimspace(var.sts_redis_key_prefix)) <= 64 &&
        can(regex("^[A-Za-z0-9_.:-]+$", trimspace(var.sts_redis_key_prefix)))
      )
    )
    error_message = "sts_redis_key_prefix is required for redis backends and may contain only ASCII letters, digits, dash, underscore, dot, or colon."
  }
}

variable "sts_redis_timeout_ms" {
  description = "Redis connection and command timeout in milliseconds."
  type        = number
  default     = 0

  validation {
    condition = (
      (var.sts_replay_backend != "redis" && var.sts_revocation_backend != "redis") ||
      (var.sts_redis_timeout_ms >= 1 && var.sts_redis_timeout_ms <= 30000)
    )
    error_message = "sts_redis_timeout_ms must be 1-30000 when redis backends are enabled."
  }
}

variable "log_level" {
  description = "STS log level."
  type        = string

  validation {
    condition     = contains(["trace", "debug", "info", "warn", "error"], var.log_level)
    error_message = "log_level must be trace, debug, info, warn, or error."
  }
}

variable "log_format" {
  description = "STS log format."
  type        = string

  validation {
    condition     = contains(["json", "text"], var.log_format)
    error_message = "log_format must be json or text."
  }
}

variable "target_policy_json" {
  description = "Target policy JSON using allowed_scopes/default_scopes entries plus optional allowed_actors/allowed_clients bindings and require_dpop booleans."
  type        = string

  validation {
    condition = (
      can(keys(jsondecode(var.target_policy_json))) &&
      length(keys(jsondecode(var.target_policy_json))) > 0 &&
      alltrue([
        for entry in values(jsondecode(var.target_policy_json)) : (
          can(tolist(entry.allowed_scopes)) &&
          length(tolist(entry.allowed_scopes)) > 0 &&
          alltrue([for scope in tolist(entry.allowed_scopes) : trimspace(tostring(scope)) != ""]) &&
          (
            !can(entry.default_scopes) ||
            (
              can(tolist(entry.default_scopes)) &&
              alltrue([for scope in tolist(entry.default_scopes) : trimspace(tostring(scope)) != ""])
            )
          ) &&
          (
            !can(entry.allowed_actors) ||
            (
              can(tolist(entry.allowed_actors)) &&
              alltrue([for actor in tolist(entry.allowed_actors) : trimspace(tostring(actor)) != ""])
            )
          ) &&
          (
            !can(entry.allowed_clients) ||
            (
              can(tolist(entry.allowed_clients)) &&
              alltrue([for client in tolist(entry.allowed_clients) : trimspace(tostring(client)) != ""])
            )
          ) &&
          (
            !can(entry.require_dpop) ||
            entry.require_dpop == true ||
            entry.require_dpop == false
          )
        )
      ])
    )
    error_message = "target_policy_json must be a non-empty JSON object whose entries include non-empty allowed_scopes plus optional non-empty default_scopes, allowed_actors, allowed_clients arrays, and boolean require_dpop."
  }
}

variable "obo_sts_private_key_json" {
  description = "Private STS signing JWK JSON. Provide from a secret manager or sensitive tfvars."
  type        = string
  sensitive   = true

  validation {
    condition     = trimspace(var.obo_sts_private_key_json) != "" && can(regex(".+", trimspace(tostring(jsondecode(var.obo_sts_private_key_json).kty))))
    error_message = "obo_sts_private_key_json must be a non-empty private JWK JSON object with kty."
  }
}

variable "actor_jwks_json" {
  description = "Public actor JWKS JSON."
  type        = string
  sensitive   = true

  validation {
    condition     = trimspace(var.actor_jwks_json) != "" && can(length(jsondecode(var.actor_jwks_json).keys)) && length(jsondecode(var.actor_jwks_json).keys) > 0
    error_message = "actor_jwks_json must be a non-empty JWKS JSON object with at least one key."
  }
}

variable "client_jwks_json" {
  description = "Public client JWKS JSON."
  type        = string
  sensitive   = true

  validation {
    condition     = trimspace(var.client_jwks_json) != "" && can(length(jsondecode(var.client_jwks_json).keys)) && length(jsondecode(var.client_jwks_json).keys) > 0
    error_message = "client_jwks_json must be a non-empty JWKS JSON object with at least one key."
  }
}

variable "idp_jwks_json" {
  description = "Public IdP JWKS JSON for offline bootstrap."
  type        = string
  sensitive   = true

  validation {
    condition     = trimspace(var.idp_jwks_json) != "" && can(length(jsondecode(var.idp_jwks_json).keys)) && length(jsondecode(var.idp_jwks_json).keys) > 0
    error_message = "idp_jwks_json must be a non-empty JWKS JSON object with at least one key."
  }
}

variable "ingress_host" {
  description = "Ingress host. Leave empty to skip Ingress."
  type        = string
  default     = ""
}

variable "ingress_tls_secret_name" {
  description = "TLS secret for ingress_host."
  type        = string
  default     = "mint-sts-tls"

  validation {
    condition     = var.ingress_host == "" || trimspace(var.ingress_tls_secret_name) != ""
    error_message = "ingress_tls_secret_name must be non-empty when ingress_host is set."
  }
}
