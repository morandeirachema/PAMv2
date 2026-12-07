variable "kubeconfig" {
  description = "Path to kubeconfig"
  type        = string
  default     = "~/.kube/config"
}

variable "kube_context" {
  description = "Kubeconfig context to use (null = current)"
  type        = string
  default     = null
}

variable "namespace" {
  type    = string
  default = "pamv2"
}

variable "image" {
  description = "pam-server container image (pin to an immutable tag or @sha256 digest; a security appliance must not track a mutable :latest)"
  type        = string
  default     = "ghcr.io/morandeirachema/pamv2:0.1.0"
}

variable "replicas" {
  type    = number
  default = 1
}

variable "master_key" {
  description = "Vault master key (PAM_MASTER_KEY), from ./pam-server -genkey"
  type        = string
  sensitive   = true
  validation {
    condition     = length(var.master_key) > 0
    error_message = "master_key must be set (generate one with ./pam-server -genkey)."
  }
}

variable "api_key" {
  description = "Admin API key (PAM_API_KEY)"
  type        = string
  sensitive   = true
  validation {
    condition     = length(var.api_key) > 0
    error_message = "api_key must be set (the bootstrap admin key presented as X-API-Key)."
  }
}

variable "break_glass_key_hash" {
  description = "SHA-256 hex of the sealed break-glass key (empty disables)"
  type        = string
  default     = ""
  sensitive   = true
}

variable "database_url" {
  description = "PostgreSQL URL (PAM_DATABASE_URL)"
  type        = string
  sensitive   = true
}

variable "agent_broker_policy" {
  description = "The agent broker's policy (YAML). Set, pam-server runs the agent broker in its own process (PAMv2's Phase 5) on agent_broker_port, which the Service exposes; empty, it does not."
  type        = string
  default     = ""
}

variable "agent_broker_port" {
  description = "The port of the agent broker in pam-server's process (PAM_AGENT_BROKER_LISTEN_ADDR)."
  type        = number
  default     = 8081
}
