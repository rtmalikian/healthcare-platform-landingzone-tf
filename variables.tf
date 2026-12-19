variable "environment" {
  description = "Deployment environment name for the landing zone."
  type        = string
  default     = "prod"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "platform_name" {
  description = "Short name for the healthcare platform."
  type        = string
  default     = "care-platform"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,30}$", var.platform_name))
    error_message = "platform_name must be lowercase letters, digits, and hyphens, 3 to 31 characters."
  }
}

variable "region_label" {
  description = "Logical region label. This local landing zone does not call a cloud API."
  type        = string
  default     = "us-west-2"

  validation {
    condition     = length(trimspace(var.region_label)) > 0
    error_message = "region_label must not be empty."
  }
}

variable "vpc_cidr" {
  description = "Base CIDR block for the platform network plan."
  type        = string
  default     = "10.42.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0))
    error_message = "vpc_cidr must be a valid CIDR block, for example 10.42.0.0/16."
  }
}

variable "az_count" {
  description = "Number of availability zones in the subnet plan."
  type        = number
  default     = 3

  validation {
    condition     = var.az_count >= 1 && var.az_count <= 6 && floor(var.az_count) == var.az_count
    error_message = "az_count must be a whole number between 1 and 6."
  }
}

variable "min_os_versions" {
  description = "Minimum supported OS versions by platform for managed endpoints."
  type        = map(string)
  default = {
    windows = "10.0.22631"
    macos   = "14.4"
    linux   = "22.04"
  }

  validation {
    condition     = length(var.min_os_versions) >= 1
    error_message = "min_os_versions must define at least one platform."
  }
}

variable "screen_lock_max_minutes" {
  description = "Maximum idle minutes before a managed endpoint must lock."
  type        = number
  default     = 10

  validation {
    condition     = var.screen_lock_max_minutes >= 1 && var.screen_lock_max_minutes <= 30
    error_message = "screen_lock_max_minutes must be between 1 and 30."
  }
}

variable "log_retention_days" {
  description = "Audit log retention in days."
  type        = number
  default     = 400

  validation {
    condition     = var.log_retention_days >= 90 && var.log_retention_days <= 2555
    error_message = "log_retention_days must be between 90 and 2555."
  }
}

variable "artifact_dir" {
  description = "Directory, relative to the root module, where rendered policy artifacts are written."
  type        = string
  default     = "artifacts"
}
