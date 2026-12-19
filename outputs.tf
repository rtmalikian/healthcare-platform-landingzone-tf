output "landing_zone_id" {
  description = "Generated landing zone identifier."
  value       = local.landing_zone_id
}

output "subnet_plan" {
  description = "Planned subnets by tier and availability zone."
  value       = module.networking.subnet_plan
}

output "identity_groups" {
  description = "Entra-style identity groups rendered by the identity module."
  value       = module.identity.group_names
}

output "device_compliance_policy_id" {
  description = "Identifier of the rendered device compliance policy."
  value       = module.device_compliance.policy_id
}

output "audit_log_config" {
  description = "Audit logging configuration rendered by the logging module."
  value       = module.logging.audit_config
}

output "artifact_files" {
  description = "Policy artifact files written by this configuration."
  value = [
    local_file.landing_zone_manifest.filename,
    module.networking.artifact_file,
    module.identity.artifact_file,
    module.device_compliance.artifact_file,
    module.logging.artifact_file,
  ]
}
