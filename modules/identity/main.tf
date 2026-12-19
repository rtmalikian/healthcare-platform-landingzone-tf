variable "platform_name" { type = string }
variable "environment" { type = string }
variable "artifact_dir" { type = string }
variable "tags" { type = map(string) }

locals {
  groups = {
    "clinical-staff" = {
      description  = "Clinical staff with access to care delivery applications."
      roles        = ["care-app.user"]
      mfa_required = true
    }
    "platform-engineers" = {
      description  = "Engineers who operate the platform. No standing production data access."
      roles        = ["platform.operator"]
      mfa_required = true
    }
    "security-auditors" = {
      description  = "Read-only access to audit logs and compliance reports."
      roles        = ["audit.reader"]
      mfa_required = true
    }
    "break-glass-admins" = {
      description  = "Emergency access. Membership is normally empty and every activation is logged."
      roles        = ["platform.admin"]
      mfa_required = true
      max_members  = 0
    }
  }

  conditional_access = [
    {
      id          = "CA-001"
      clause      = "identity.conditional_access.mfa_for_phi"
      description = "Require MFA and a compliant device for applications that handle patient data."
      conditions  = { applications = ["care-app", "ehr-integration"], client_apps = ["browser", "mobile"] }
      controls    = { grant = ["mfa", "compliant_device"], session = { sign_in_frequency_hours = 12 } }
    },
    {
      id          = "CA-002"
      clause      = "identity.conditional_access.block_legacy_auth"
      description = "Block legacy authentication protocols for all users."
      conditions  = { client_apps = ["exchange_active_sync", "imap", "pop3"] }
      controls    = { grant = ["block"] }
    },
    {
      id          = "CA-003"
      clause      = "identity.conditional_access.privileged_session"
      description = "Privileged roles require a phishing-resistant authenticator and a compliant device."
      conditions  = { roles = ["platform.admin", "platform.operator"] }
      controls    = { grant = ["phishing_resistant_mfa", "compliant_device"], session = { sign_in_frequency_hours = 4 } }
    },
  ]
}

resource "terraform_data" "identity_guard" {
  input = keys(local.groups)

  lifecycle {
    precondition {
      condition     = local.groups["break-glass-admins"].max_members == 0
      error_message = "break-glass-admins must have max_members = 0 for standing membership."
    }
  }
}

resource "local_file" "identity_policy" {
  filename = "${path.root}/${var.artifact_dir}/identity-policy.json"
  content = jsonencode({
    policy_id          = "${var.platform_name}-${var.environment}-identity"
    platform           = var.platform_name
    environment        = var.environment
    tags               = var.tags
    groups             = local.groups
    conditional_access = local.conditional_access
  })
  file_permission = "0644"
}

output "group_names" {
  value = sort(keys(local.groups))
}

output "artifact_file" {
  value = local_file.identity_policy.filename
}
