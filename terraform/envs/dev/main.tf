terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }

  # Bucket, key and lock table come from backend.hcl, which is not committed:
  #   terraform init -backend-config=backend.hcl
  backend "s3" {}
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      owner               = var.owner
      cost-center         = var.cost_center
      data-classification = "internal"
      environment         = "dev"
      managed-by          = "terraform"
    }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "owner" {
  description = "Team or person responsible for these resources."
  type        = string
}

variable "cost_center" {
  description = "Cost center the spend is charged to."
  type        = string
}

module "ml_artifacts" {
  source      = "../../modules/ml-artifact-bucket"
  name_prefix = "dsplatform"
  environment = "dev"
}

output "artifact_bucket" {
  value = module.ml_artifacts.bucket_name
}

output "training_role_arn" {
  value = module.ml_artifacts.training_role_arn
}
