terraform {
  required_version = ">= 1.6.0"

  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.38"
    }
  }
}

provider "kubernetes" {
  config_path    = var.kubernetes_config_path
  config_context = trimspace(var.kubernetes_config_context) == "" ? null : var.kubernetes_config_context
}
