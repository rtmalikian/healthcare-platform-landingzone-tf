variable "platform_name" { type = string }
variable "environment" { type = string }
variable "log_retention_days" { type = number }
variable "artifact_dir" { type = string }
variable "tags" { type = map(string) }

locals {
  audit_config = {
    config_id      = "${var.platform_name}-${var.environment}-audit-logging"
    platform       = var.platform_name
    environment    = var.environment
    tags           = var.tags
    retention_days = var.log_retention_days
    clause         = "logging.audit.enabled"
    sources = [
      { name = "identity-signins", enabled = true, clause = "logging.audit.identity" },
      { name = "device-compliance", enabled = true, clause = "logging.audit.device_compliance" },
      { name = "platform-api", enabled = true, clause = "logging.audit.platform_api" },
      { name = "break-glass-activations", enabled = true, clause = "logging.audit.break_glass" },
    ]
    sinks = [
      { name = "immutable-audit-store", type = "worm", encryption = "kms" },
      { name = "siem-forward", type = "syslog-tls", encryption = "tls" },
    ]
    alert_on = ["break-glass-activation", "compliance-policy-change", "audit-sink-failure"]
  }
}

resource "terraform_data" "logging_guard" {
  input = local.audit_config.retention_days

  lifecycle {
    precondition {
      condition     = local.audit_config.retention_days >= 365
      error_message = "Audit log retention for this platform must be at least 365 days."
    }
  }
}

resource "local_file" "audit_config" {
  filename        = "${path.root}/${var.artifact_dir}/audit-logging-config.json"
  content         = jsonencode(local.audit_config)
  file_permission = "0644"
}

output "audit_config" {
  value = local.audit_config
}

output "artifact_file" {
  value = local_file.audit_config.filename
}
