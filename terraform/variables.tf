variable "region" {
  description = "AWS region for the isolated lab."
  type        = string
  default     = "us-east-1"
}

variable "account_id" {
  description = "12-digit ID of the dedicated lab account. Terraform refuses to run against any other account."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be a 12-digit AWS account ID."
  }
}

variable "resource_prefix" {
  description = "Prefix for all lab resource names."
  type        = string
  default     = "aegistwin-lab"
}

variable "unique_suffix" {
  description = "Short lowercase suffix that makes S3 bucket names globally unique (e.g. your initials + digits)."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9]{3,12}$", var.unique_suffix))
    error_message = "unique_suffix must be 3-12 lowercase letters/digits."
  }
}

variable "provisioning_profile" {
  description = "Local AWS CLI named profile used ONLY for human-reviewed Terraform operations."
  type        = string
  default     = "aegistwin-provisioner"
}

variable "log_retention_days" {
  description = "CloudWatch log retention for the Lambda function."
  type        = number
  default     = 7
}

variable "enable_monitoring" {
  description = "Create CloudTrail, EventBridge rules and the SQS queue."
  type        = bool
  default     = true
}

variable "operator_user_name" {
  description = "Name of the restricted AegisTwin operator IAM user (no access keys are created by Terraform)."
  type        = string
  default     = "aegistwin-lab-operator"
}
