# =============================================================================
# variables.tf
# SEC_INTENT: this root can ONLY target floci. There is deliberately no
# "use real AWS" switch — the endpoint must be a loopback URL.
# =============================================================================

variable "localstack_endpoint" {
  description = "Base URL of the floci-core emulator. Must be a loopback address."
  type        = string
  default     = "http://localhost:4566"

  validation {
    condition     = can(regex("^https?://(localhost|127\\.0\\.0\\.1|\\[::1\\])(:[0-9]+)?/?$", var.localstack_endpoint))
    error_message = "localstack_endpoint must point at a loopback floci emulator (localhost / 127.0.0.1 / [::1]). Real cloud endpoints are not allowed."
  }
}

variable "environment" {
  description = "Tag value. Never set to 'prod' for this sandbox."
  type        = string
  default     = "sandbox"

  validation {
    condition     = !contains(["prod", "production"], lower(var.environment))
    error_message = "This is a sandbox — environment may not be 'prod'/'production'."
  }
}
