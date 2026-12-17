variable "project_id" {
  description = "Dedicated synthetic AegisTwin GCP project ID (never use production or shared institutional projects)."
  type        = string
}

variable "region" {
  description = "US region for free-tier-eligible Cloud Storage, Cloud Run, Artifact Registry, and Firestore."
  type        = string
  default     = "us-central1"
}

variable "resource_prefix" {
  description = "Logical prefix for lab resource names."
  type        = string
  default     = "aegistwin"
}

variable "unique_suffix" {
  description = "Short unique suffix for globally unique Cloud Storage bucket names (e.g. project number tail or random hex)."
  type        = string
}

variable "deploy_cloud_run" {
  description = "Stage gate: set false during Stage A bootstrap (before container image exists), true for Stage C Cloud Run deployment."
  type        = bool
  default     = false
}

variable "document_service_image" {
  description = "Validated Artifact Registry container image digest/tag for lab/document_service (built in Stage B)."
  type        = string
  default     = ""
}

variable "operator_member" {
  description = "Optional human operator identity (e.g. 'user:you@example.com') granted TokenCreator ONLY on aegistwin-controller."
  type        = string
  default     = ""
}
