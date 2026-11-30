# =============================================================================
# variables.tf
# SEC_INTENT: this root can ONLY target floci-az. There is deliberately no
# "use real Azure" switch — the metadata host must be loopback.
# =============================================================================

variable "floci_az_endpoint" {
  description = "host:port of floci-az's Azure Stack metadata endpoint (loopback only). Requires floci-az started with FLOCI_AZ_TLS_ENABLED=true — see scripts/start-floci-az.sh."
  type        = string
  default     = "localhost:4577"

  validation {
    condition     = can(regex("^(localhost|127\\.0\\.0\\.1|\\[::1\\])(:[0-9]+)?$", var.floci_az_endpoint))
    error_message = "floci_az_endpoint must be a loopback host:port (localhost / 127.0.0.1 / [::1]). Real Azure is not allowed."
  }
}

variable "environment" {
  description = "Tag value. Never set to 'prod' for this sandbox."
  type        = string
  default     = "sandbox"
}
