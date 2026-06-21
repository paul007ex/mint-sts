locals {
  labels = {
    "app.kubernetes.io/name" = var.name
  }

  sts_secret_mount = "/run/secrets/sts"
  runtime_uid      = 10001
  runtime_gid      = 10001
}

resource "kubernetes_namespace_v1" "this" {
  metadata {
    name   = var.namespace
    labels = local.labels
  }
}

resource "kubernetes_service_account_v1" "this" {
  metadata {
    name      = var.name
    namespace = kubernetes_namespace_v1.this.metadata[0].name
    labels    = local.labels
  }

  automount_service_account_token = false
}

resource "kubernetes_config_map_v1" "this" {
  metadata {
    name      = "${var.name}-config"
    namespace = kubernetes_namespace_v1.this.metadata[0].name
    labels    = local.labels
  }

  data = merge({
    IDP_ISSUER                     = var.idp_issuer
    EXPECTED_SUBJECT_AUD           = var.expected_subject_aud
    OBO_STS_ISSUER                 = var.sts_issuer
    ACTOR_IDS                      = var.actor_ids
    CLIENT_IDS                     = var.client_ids
    GATEWAY_ACTOR_ID               = var.gateway_actor_id
    STS_TOKEN_EXCHANGE_MODE        = var.token_exchange_mode
    CLIENT_AUTH_POLICY             = var.client_auth_policy
    STS_SIGNING_PROVIDER           = var.sts_signing_provider
    STS_SIGNING_KID                = var.sts_signing_kid
    STS_SIGNING_ALG                = var.sts_signing_alg
    STS_PQC_PREFERRED              = tostring(var.sts_pqc_preferred)
    STS_ALLOW_NON_PQC              = tostring(var.sts_allow_non_pqc)
    STS_INBOUND_PQC_PREFERRED      = tostring(var.sts_inbound_pqc_preferred)
    STS_ALLOW_NON_PQC_INBOUND      = tostring(var.sts_allow_non_pqc_inbound)
    STS_INBOUND_ASSERTION_ALGS     = var.sts_inbound_assertion_algs
    STS_SUBJECT_TOKEN_SIGNING_ALGS = var.sts_subject_token_signing_algs
    STS_SECRETS_DIR                = local.sts_secret_mount
    STS_REPLAY_BACKEND             = var.sts_replay_backend
    STS_REVOCATION_BACKEND         = var.sts_revocation_backend
    STS_REDIS_REQUIRE_TLS          = tostring(var.sts_redis_url_scheme == "rediss")
    STS_REDIS_KEY_PREFIX           = var.sts_redis_key_prefix
    STS_REDIS_TIMEOUT_MS           = tostring(var.sts_redis_timeout_ms)
    STS_HTTP_ADDR                  = "0.0.0.0:8888"
    ALLOW_INSECURE_HTTP_BIND       = "true"
    STS_ENABLE_METRICS             = "true"
    LOG_FORMAT                     = var.log_format
    LOG_LEVEL                      = var.log_level
    TARGET_POLICY_JSON             = var.target_policy_json
    },
    trimspace(var.sts_redis_tls_ca_pem) == "" ? {} : {
      STS_REDIS_TLS_CA_FILE = "${local.sts_secret_mount}/redis_ca.pem"
    },
    trimspace(var.sts_redis_tls_client_cert_pem) == "" ? {} : {
      STS_REDIS_TLS_CLIENT_CERT_FILE = "${local.sts_secret_mount}/redis_client.crt"
    },
    trimspace(var.sts_redis_tls_client_key_pem) == "" ? {} : {
      STS_REDIS_TLS_CLIENT_KEY_FILE = "${local.sts_secret_mount}/redis_client.key"
    }
  )

  lifecycle {
    precondition {
      condition     = (trimspace(var.sts_redis_tls_client_cert_pem) == "") == (trimspace(var.sts_redis_tls_client_key_pem) == "")
      error_message = "sts_redis_tls_client_cert_pem and sts_redis_tls_client_key_pem must be set together."
    }

    precondition {
      condition = (
        (trimspace(var.sts_redis_tls_ca_pem) == "" &&
          trimspace(var.sts_redis_tls_client_cert_pem) == "" &&
        trimspace(var.sts_redis_tls_client_key_pem) == "") ||
        var.sts_redis_url_scheme == "rediss"
      )
      error_message = "Redis TLS CA/client material requires sts_redis_url_scheme=rediss."
    }
  }
}

resource "kubernetes_secret_v1" "this" {
  metadata {
    name      = "${var.name}-secrets"
    namespace = kubernetes_namespace_v1.this.metadata[0].name
    labels    = local.labels
  }

  data = merge({
    "obo_sts_private_key.json" = var.obo_sts_private_key_json
    "actor_jwks.json"          = var.actor_jwks_json
    "client_jwks.json"         = var.client_jwks_json
    "idp_jwks.json"            = var.idp_jwks_json
    "redis_url"                = var.sts_redis_url
    },
    trimspace(var.sts_redis_tls_ca_pem) == "" ? {} : {
      "redis_ca.pem" = var.sts_redis_tls_ca_pem
    },
    trimspace(var.sts_redis_tls_client_cert_pem) == "" ? {} : {
      "redis_client.crt" = var.sts_redis_tls_client_cert_pem
    },
    trimspace(var.sts_redis_tls_client_key_pem) == "" ? {} : {
      "redis_client.key" = var.sts_redis_tls_client_key_pem
    }
  )
}

resource "kubernetes_deployment_v1" "this" {
  metadata {
    name      = var.name
    namespace = kubernetes_namespace_v1.this.metadata[0].name
    labels    = local.labels
  }

  spec {
    replicas = var.replicas

    strategy {
      type = "RollingUpdate"

      rolling_update {
        max_surge       = "0"
        max_unavailable = "1"
      }
    }

    selector {
      match_labels = local.labels
    }

    template {
      metadata {
        labels = local.labels
        annotations = {
          "qumint-sts.io/secret-revision" = var.sts_secret_revision
        }
      }

      spec {
        service_account_name             = kubernetes_service_account_v1.this.metadata[0].name
        automount_service_account_token  = false
        termination_grace_period_seconds = 60

        topology_spread_constraint {
          max_skew           = 1
          topology_key       = "kubernetes.io/hostname"
          when_unsatisfiable = "DoNotSchedule"

          label_selector {
            match_labels = local.labels
          }
        }

        security_context {
          run_as_non_root = true
          run_as_user     = local.runtime_uid
          run_as_group    = local.runtime_gid
          fs_group        = local.runtime_gid

          fs_group_change_policy = "OnRootMismatch"

          seccomp_profile {
            type = "RuntimeDefault"
          }
        }

        container {
          name              = "sts"
          image             = var.image
          image_pull_policy = "IfNotPresent"
          args              = ["serve"]

          port {
            name           = "http"
            container_port = 8888
          }

          env_from {
            config_map_ref {
              name = kubernetes_config_map_v1.this.metadata[0].name
            }
          }

          env {
            name  = "OBO_STS_KEY_FILE"
            value = "${local.sts_secret_mount}/obo_sts_private_key.json"
          }

          env {
            name  = "ACTOR_JWKS_FILE"
            value = "${local.sts_secret_mount}/actor_jwks.json"
          }

          env {
            name  = "CLIENT_JWKS_FILE"
            value = "${local.sts_secret_mount}/client_jwks.json"
          }

          env {
            name  = "IDP_JWKS_FILE"
            value = "${local.sts_secret_mount}/idp_jwks.json"
          }

          env {
            name = "STS_REDIS_URL"

            value_from {
              secret_key_ref {
                name = kubernetes_secret_v1.this.metadata[0].name
                key  = "redis_url"
              }
            }
          }

          volume_mount {
            name       = "sts-secrets"
            mount_path = local.sts_secret_mount
            read_only  = true
          }

          readiness_probe {
            http_get {
              path = "/readyz"
              port = "http"
            }
            initial_delay_seconds = 3
            period_seconds        = 10
            timeout_seconds       = 2
            failure_threshold     = 3
          }

          startup_probe {
            http_get {
              path = "/readyz"
              port = "http"
            }
            period_seconds    = 2
            timeout_seconds   = 2
            failure_threshold = 30
          }

          liveness_probe {
            http_get {
              path = "/livez"
              port = "http"
            }
            initial_delay_seconds = 10
            period_seconds        = 30
            timeout_seconds       = 2
            failure_threshold     = 3
          }

          lifecycle {
            pre_stop {
              exec {
                command = ["/bin/sh", "-c", "sleep 5"]
              }
            }
          }

          resources {
            requests = {
              cpu    = "50m"
              memory = "128Mi"
            }
            limits = {
              cpu    = "500m"
              memory = "512Mi"
            }
          }

          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            run_as_non_root            = true
            run_as_user                = local.runtime_uid
            run_as_group               = local.runtime_gid

            capabilities {
              drop = ["ALL"]
            }
          }
        }

        volume {
          name = "sts-secrets"

          secret {
            secret_name  = kubernetes_secret_v1.this.metadata[0].name
            default_mode = "0440"
          }
        }
      }
    }
  }
}

resource "kubernetes_pod_disruption_budget_v1" "this" {
  count = var.replicas > 1 ? 1 : 0

  metadata {
    name      = var.name
    namespace = kubernetes_namespace_v1.this.metadata[0].name
    labels    = local.labels
  }

  spec {
    min_available = 1

    selector {
      match_labels = local.labels
    }
  }
}

resource "kubernetes_service_v1" "this" {
  metadata {
    name      = var.name
    namespace = kubernetes_namespace_v1.this.metadata[0].name
    labels    = local.labels
  }

  spec {
    type     = "ClusterIP"
    selector = local.labels

    port {
      name        = "http"
      port        = 8888
      target_port = "http"
    }
  }
}

resource "kubernetes_ingress_v1" "this" {
  count = var.ingress_host == "" ? 0 : 1

  metadata {
    name      = var.name
    namespace = kubernetes_namespace_v1.this.metadata[0].name
    labels    = local.labels
    annotations = {
      "nginx.ingress.kubernetes.io/force-ssl-redirect" = "true"
    }
  }

  spec {
    tls {
      hosts       = [var.ingress_host]
      secret_name = var.ingress_tls_secret_name
    }

    rule {
      host = var.ingress_host

      http {
        path {
          path      = "/"
          path_type = "Prefix"

          backend {
            service {
              name = kubernetes_service_v1.this.metadata[0].name

              port {
                name = "http"
              }
            }
          }
        }
      }
    }
  }
}
