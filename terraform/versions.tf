terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }
}

# Credentials come from the AWS default provider chain / named profile.
# Never put access keys in Terraform source or variables.
provider "aws" {
  region              = var.region
  profile             = var.provisioning_profile
  allowed_account_ids = [var.account_id]

  default_tags {
    tags = {
      aegistwin = "lab"
      project   = "AegisTwin"
    }
  }
}
