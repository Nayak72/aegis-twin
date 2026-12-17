# Keyless Application Default Credentials (`gcloud auth application-default login`).
# Never embed service account JSON keys or static tokens in Terraform files.
provider "google" {
  project = var.project_id
  region  = var.region
}
