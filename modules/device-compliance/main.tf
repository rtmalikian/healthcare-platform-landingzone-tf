variable "platform_name" { type = string }
variable "environment" { type = string }
variable "min_os_versions" { type = map(string) }
variable "screen_lock_max_minutes" { type = number }
variable "artifact_dir" { type = string }
variable "tags" { type = map(string) }

locals {
  policy = {
    policy_id   = "${var.platform_name}-${var.environment}-device-compliance"
    platform    = var.platform_name
    environment = var.environment
    tags        = var.tags
    rules = [
      {
        id              = "DC-001"
        clause          = "device.os_version.minimum"
        description     = "Managed endpoints must run a supported OS version."
        min_os_versions = var.min_os_versions
      },
      {
        id                       = "DC-002"
        clause                   = "device.disk_encryption.required"
        description              = "Full-disk encryption must be enabled."
        disk_encryption_required = true
      },
      {
        id                = "DC-003"
        clause            = "device.firewall.required"
        description       = "Host firewall must be enabled."
        firewall_required = true
      },
      {
        id                   = "DC-004"
        clause               = "device.edr.healthy"
        description          = "Endpoint detection and response agent must be installed and healthy."
        edr_required         = true
        edr_healthy_required = true
      },
      {
        id                      = "DC-005"
        clause                  = "device.screen_lock.maximum"
        description             = "Endpoints must lock after at most the configured idle minutes."
        screen_lock_max_minutes = var.screen_lock_max_minutes
      },
      {
        id                 = "DC-006"
        clause             = "device.last_seen.freshness"
        description        = "Endpoints must report in at least every 30 days."
        last_seen_max_days = 30
      },
    ]
    desired_state = {
      min_os_versions          = var.min_os_versions
      disk_encryption_required = true
      firewall_required        = true
      edr_required             = true
      edr_healthy_required     = true
      screen_lock_max_minutes  = var.screen_lock_max_minutes
      last_seen_max_days       = 30
    }
  }
}

resource "local_file" "compliance_policy" {
  filename        = "${path.root}/${var.artifact_dir}/device-compliance-policy.json"
  content         = jsonencode(local.policy)
  file_permission = "0644"
}

output "policy_id" {
  value = local.policy.policy_id
}

output "artifact_file" {
  value = local_file.compliance_policy.filename
}
