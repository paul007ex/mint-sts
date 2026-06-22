# Copy this file to a local, ignored path before using it:
#
#   mkdir -p .local/terraform
#   cp deploy/terraform/kubernetes/examples/qa-local.example.tfvars .local/terraform/qa-local.auto.tfvars
#   chmod 600 .local/terraform/qa-local.auto.tfvars
#
# Replace every example.invalid value and placeholder JSON block with values for
# the real QA cluster and tenant. Do not commit the copied file.

namespace = "mint-sts"
name      = "mint-sts"
image     = "mint-sts:local"
replicas  = 1

kubernetes_config_path    = "/absolute/path/to/kubeconfig"
kubernetes_config_context = ""

idp_issuer           = "https://idp.example.invalid/oauth2/default"
expected_subject_aud = "api://obo"
sts_issuer           = "https://sts.example.invalid"

actor_ids        = "chat-mcp"
client_ids       = "chat-mcp"
gateway_actor_id = "chat-mcp"

sts_signing_provider = "file"
sts_signing_kid      = "sts-key-qa"
sts_signing_alg      = "RS256"
sts_secret_revision  = "manual-qa-001"

# Classical local QA profile. Do not use this block as a PQC hardening claim.
sts_pqc_preferred              = false
sts_allow_non_pqc              = true
sts_inbound_pqc_preferred      = false
sts_allow_non_pqc_inbound      = true
sts_inbound_assertion_algs     = "RS256"
sts_subject_token_signing_algs = "RS256"

token_exchange_mode = "delegation"
client_auth_policy  = "auto"

# Single-replica local QA profile. Multi-replica proof requires Redis/Valkey
# shared replay and revocation state plus a redis-state image.
sts_replay_backend        = "memory"
sts_revocation_backend    = "memory"
sts_redis_url             = ""
sts_redis_allow_plaintext = false
sts_redis_url_scheme      = "rediss"
sts_redis_key_prefix      = ""
sts_redis_timeout_ms      = 0

log_level  = "info"
log_format = "json"

target_policy_json = <<JSON
{
  "api://chat-mcp": {
    "allowed_scopes": ["chat.read"],
    "default_scopes": ["chat.read"],
    "allowed_actors": ["chat-mcp"],
    "allowed_clients": ["chat-mcp"]
  }
}
JSON

# Replace with the real STS private JWK JSON from a local secret file or secret
# manager. The placeholder is structurally valid only so Terraform can parse the
# profile shape.
obo_sts_private_key_json = <<JSON
{"kty":"RSA","kid":"replace-with-real-private-sts-key"}
JSON

# Replace with the public actor/client/IdP JWKS JSON used by the QA deployment.
actor_jwks_json = <<JSON
{"keys":[{"kty":"RSA","kid":"replace-with-real-actor-key"}]}
JSON

client_jwks_json = <<JSON
{"keys":[{"kty":"RSA","kid":"replace-with-real-client-key"}]}
JSON

idp_jwks_json = <<JSON
{"keys":[{"kty":"RSA","kid":"replace-with-real-idp-key"}]}
JSON

ingress_host            = ""
ingress_tls_secret_name = "mint-sts-tls"
