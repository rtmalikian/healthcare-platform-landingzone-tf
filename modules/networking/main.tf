variable "vpc_cidr" {
  type = string
  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0))
    error_message = "vpc_cidr must be a valid CIDR block."
  }
}

variable "az_count" {
  type = number
  validation {
    condition     = var.az_count >= 1 && var.az_count <= 6
    error_message = "az_count must be between 1 and 6."
  }
}

variable "artifact_dir" {
  type = string
}

variable "tags" {
  type = map(string)
}

locals {
  tiers = {
    public  = 0
    app     = 10
    data    = 20
    private = 30
  }

  subnet_plan = {
    for tier, offset in local.tiers : tier => [
      for i in range(var.az_count) : {
        az_index = i
        cidr     = cidrsubnet(var.vpc_cidr, 8, offset + i)
        tier     = tier
      }
    ]
  }
}

resource "terraform_data" "subnet_plan_guard" {
  input = local.subnet_plan

  lifecycle {
    precondition {
      condition     = length(flatten([for t in values(local.subnet_plan) : t])) == length(local.tiers) * var.az_count
      error_message = "Subnet plan must contain one subnet per tier per AZ."
    }
  }
}

resource "local_file" "subnet_plan" {
  filename        = "${path.root}/${var.artifact_dir}/networking-subnet-plan.json"
  content         = jsonencode({ vpc_cidr = var.vpc_cidr, az_count = var.az_count, tags = var.tags, subnets = local.subnet_plan })
  file_permission = "0644"
}

output "subnet_plan" {
  value = local.subnet_plan
}

output "artifact_file" {
  value = local_file.subnet_plan.filename
}
