# Healthcare platform landing zone, rendered entirely with local providers.
# No cloud credentials are needed: every resource here is local_file,
# random_id, or terraform_data, so init, validate, plan, and apply run
# on a laptop or in CI with no account access.

resource "random_id" "landing_zone" {
  byte_length = 4
  prefix      = "${var.platform_name}-${var.environment}-"
}

locals {
  landing_zone_id = random_id.landing_zone.hex
  common_tags = {
    platform    = var.platform_name
    environment = var.environment
    region      = var.region_label
    managed_by  = "terraform"
    data_class  = "phi-adjacent-platform"
  }
}

module "networking" {
  source       = "./modules/networking"
  vpc_cidr     = var.vpc_cidr
  az_count     = var.az_count
  artifact_dir = var.artifact_dir
  tags         = local.common_tags
}

module "identity" {
  source        = "./modules/identity"
  platform_name = var.platform_name
  environment   = var.environment
  artifact_dir  = var.artifact_dir
  tags          = local.common_tags
}

module "device_compliance" {
  source                  = "./modules/device-compliance"
  platform_name           = var.platform_name
  environment             = var.environment
  min_os_versions         = var.min_os_versions
  screen_lock_max_minutes = var.screen_lock_max_minutes
  artifact_dir            = var.artifact_dir
  tags                    = local.common_tags
}

module "logging" {
  source             = "./modules/logging"
  platform_name      = var.platform_name
  environment        = var.environment
  log_retention_days = var.log_retention_days
  artifact_dir       = var.artifact_dir
  tags               = local.common_tags
}

resource "terraform_data" "landing_zone_manifest" {
  input = {
    landing_zone_id = local.landing_zone_id
    tags            = local.common_tags
  }
}

resource "local_file" "landing_zone_manifest" {
  filename = "${path.module}/${var.artifact_dir}/landing-zone-manifest.json"
  content = jsonencode({
    landing_zone_id = local.landing_zone_id
    platform        = var.platform_name
    environment     = var.environment
    region          = var.region_label
    tags            = local.common_tags
    modules = {
      networking        = module.networking.subnet_plan
      identity_groups   = module.identity.group_names
      compliance_policy = module.device_compliance.policy_id
      logging           = module.logging.audit_config
    }
  })
  file_permission = "0644"
}
