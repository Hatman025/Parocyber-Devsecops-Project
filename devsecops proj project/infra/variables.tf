variable "region" {
  description = "AWS region to deploy into"
  type        = string
  default     = "us-east-1"
}

variable "github_repo" {
  description = "Your GitHub repo as owner/name, e.g. kings/parcelpoint"
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", var.github_repo))
    error_message = "Use the form owner/name, with no https:// and no .git."
  }
}

variable "create_oidc_provider" {
  description = "Set to false if your AWS account already has the GitHub OIDC provider"
  type        = bool
  default     = true
}

variable "reserved_concurrency" {
  description = <<-EOT
    Maximum copies of the function running at once. Caps cost if someone floods
    the public URL. New AWS accounts often have an account limit of only 10 and
    cannot reserve any; leave it at -1 (no reservation) in that case.
  EOT
  type        = number
  default     = -1
}
