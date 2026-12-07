# PAMv2 on Kubernetes, as code. Applies the same topology as deploy/k8s
# but parameterized and state-managed (Terraform >= 1.6 / OpenTofu).
#
#   terraform init
#   terraform apply -var master_key=... -var api_key=... -var database_url=...
#
# Upgrading state created before the hashicorp/kubernetes 3.x move. Provider 3.0
# deprecated the unversioned resource types this module used, so it now uses the
# _v1 ones. The namespace moves itself (the moved block below); the provider
# cannot move the other three, so re-adopt them once, without touching the live
# objects, before the first plan on this version (namespace "pamv1" shown):
#
#   terraform state rm kubernetes_secret.pam kubernetes_deployment.pam kubernetes_service.pam
#   terraform import kubernetes_secret_v1.pam     pamv1/pam-secrets
#   terraform import kubernetes_deployment_v1.pam pamv1/pam-server
#   terraform import kubernetes_service_v1.pam    pamv1/pam-server

terraform {
  # 1.8 for the moved block across resource types below.
  required_version = ">= 1.8"
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = ">= 3.0, < 4.0" # bounded so a provider major bump can't land unreviewed
    }
  }

  # State holds the applied PAM_MASTER_KEY and PAM_API_KEY in cleartext, so it
  # MUST live in an encrypted, access-controlled remote backend — never the
  # default local terraform.tfstate. Configure one before apply, e.g.:
  #
  # backend "s3" {
  #   bucket       = "my-tf-state"
  #   key          = "pamv2/terraform.tfstate"
  #   region       = "eu-west-1"
  #   encrypt      = true
  #   kms_key_id   = "arn:aws:kms:...:key/..."
  #   use_lockfile = true
  # }
}

provider "kubernetes" {
  config_path    = var.kubeconfig
  config_context = var.kube_context
}

# State from before the 3.x move named this kubernetes_namespace; the provider
# supports moving it to the _v1 type in place.
moved {
  from = kubernetes_namespace.pam
  to   = kubernetes_namespace_v1.pam
}

resource "kubernetes_namespace_v1" "pam" {
  metadata {
    name = var.namespace
    labels = {
      "app.kubernetes.io/name"             = "pamv2"
      "pod-security.kubernetes.io/enforce" = "restricted"
    }
  }
}

resource "kubernetes_secret_v1" "pam" {
  metadata {
    name      = "pam-secrets"
    namespace = kubernetes_namespace_v1.pam.metadata[0].name
  }
  data = {
    PAM_MASTER_KEY           = var.master_key
    PAM_API_KEY              = var.api_key
    PAM_BREAK_GLASS_KEY_HASH = var.break_glass_key_hash
    PAM_DATABASE_URL         = var.database_url
  }
}

locals {
  agent_broker = var.agent_broker_policy != ""
}

# The agent broker's policy, which pam-server reads as PAM_POLICY_FILE and
# reloads when it changes (PAMv2's Phase 5).
resource "kubernetes_config_map_v1" "agent_policy" {
  count = local.agent_broker ? 1 : 0
  metadata {
    name      = "pam-agent-policy"
    namespace = kubernetes_namespace_v1.pam.metadata[0].name
    labels    = { "app.kubernetes.io/name" = "pamv2" }
  }
  data = {
    "policy.yaml" = var.agent_broker_policy
  }
}

resource "kubernetes_deployment_v1" "pam" {
  metadata {
    name      = "pam-server"
    namespace = kubernetes_namespace_v1.pam.metadata[0].name
    labels    = { "app.kubernetes.io/name" = "pamv2" }
  }
  spec {
    replicas = var.replicas
    selector {
      match_labels = { "app.kubernetes.io/name" = "pamv2" }
    }
    template {
      metadata {
        labels = { "app.kubernetes.io/name" = "pamv2" }
      }
      spec {
        automount_service_account_token = false
        security_context {
          run_as_non_root = true
          run_as_user     = 65532 # distroless nonroot UID, numeric so runAsNonRoot is verifiable
          run_as_group    = 65532
          fs_group        = 65532 # make the /data volume writable (SSH host key + recordings)
          seccomp_profile {
            type = "RuntimeDefault"
          }
        }
        volume {
          name = "data"
          empty_dir {}
        }
        dynamic "volume" {
          for_each = local.agent_broker ? [1] : []
          content {
            name = "agent-policy"
            config_map {
              name = kubernetes_config_map_v1.agent_policy[0].metadata[0].name
            }
          }
        }
        container {
          name  = "pam-server"
          image = var.image
          port {
            container_port = 8080
            name           = "http"
          }
          port {
            container_port = 2222
            name           = "ssh"
          }
          dynamic "port" {
            for_each = local.agent_broker ? [var.agent_broker_port] : []
            content {
              container_port = port.value
              name           = "agents"
            }
          }
          env_from {
            secret_ref {
              name = kubernetes_secret_v1.pam.metadata[0].name
            }
          }
          env {
            name  = "PAM_SSH_HOST_KEY"
            value = "/data/ssh_host_key"
          }
          env {
            name  = "PAM_RECORDING_DIR"
            value = "/data/recordings"
          }
          dynamic "env" {
            for_each = local.agent_broker ? [1] : []
            content {
              name  = "PAM_POLICY_FILE"
              value = "/etc/pamv2/agent-broker/policy.yaml"
            }
          }
          dynamic "env" {
            for_each = local.agent_broker ? [var.agent_broker_port] : []
            content {
              name  = "PAM_AGENT_BROKER_LISTEN_ADDR"
              value = ":${env.value}"
            }
          }
          volume_mount {
            name       = "data"
            mount_path = "/data"
          }
          dynamic "volume_mount" {
            for_each = local.agent_broker ? [1] : []
            content {
              name       = "agent-policy"
              mount_path = "/etc/pamv2/agent-broker"
              read_only  = true
            }
          }
          security_context {
            allow_privilege_escalation = false
            read_only_root_filesystem  = true
            capabilities {
              drop = ["ALL"]
            }
          }
          readiness_probe {
            http_get {
              path = "/healthz"
              port = "http"
            }
            initial_delay_seconds = 2
            period_seconds        = 5
          }
          liveness_probe {
            http_get {
              path = "/healthz"
              port = "http"
            }
            period_seconds = 15
          }
          resources {
            requests = {
              cpu    = "50m"
              memory = "64Mi"
            }
            limits = {
              memory = "256Mi"
            }
          }
        }
      }
    }
  }
}

resource "kubernetes_service_v1" "pam" {
  metadata {
    name      = "pam-server"
    namespace = kubernetes_namespace_v1.pam.metadata[0].name
    labels    = { "app.kubernetes.io/name" = "pamv2" }
  }
  spec {
    type     = "ClusterIP"
    selector = { "app.kubernetes.io/name" = "pamv2" }
    port {
      name        = "http"
      port        = 8080
      target_port = "http"
    }
    port {
      name        = "ssh"
      port        = 2222
      target_port = "ssh"
    }
    dynamic "port" {
      for_each = local.agent_broker ? [var.agent_broker_port] : []
      content {
        name        = "agents"
        port        = port.value
        target_port = "agents"
      }
    }
  }
}
