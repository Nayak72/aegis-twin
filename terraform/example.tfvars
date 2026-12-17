# Copy to terraform.tfvars (git-ignored) and replace with your dedicated synthetic GCP project details.
# Never embed service account JSON keys or tokens here.

project_id             = "aegistwin-gcp-lab-0001"
region                 = "us-central1"
resource_prefix        = "aegistwin"
unique_suffix          = "lab01"
deploy_cloud_run       = false
document_service_image = ""
operator_member        = ""
