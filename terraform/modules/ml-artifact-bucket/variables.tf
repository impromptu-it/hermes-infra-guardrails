variable "name_prefix" {
  description = "Prefix for resource names, for example the team or org name."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9-]{2,20}$", var.name_prefix))
    error_message = "name_prefix must be 2-20 lowercase letters, digits or hyphens."
  }
}

variable "environment" {
  description = "Environment name (dev, staging, prod)."
  type        = string

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be dev, staging or prod."
  }
}

variable "training_prefixes" {
  description = "Key prefixes in the bucket that training jobs may read and write."
  type        = list(string)
  default     = ["datasets", "checkpoints", "models"]
}

variable "noncurrent_version_retention_days" {
  description = "Days to keep old object versions before they expire."
  type        = number
  default     = 90
}
