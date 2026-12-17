# Stage C deployment: private Cloud Run Document Service with request-based billing, min=0, max=1.
# Requires authenticated Cloud Run IAM invocation; public allUsers access is never granted.
resource "google_cloud_run_v2_service" "document_service" {
  count               = var.deploy_cloud_run ? 1 : 0
  name                = "${var.resource_prefix}-document-service"
  location            = var.region
  ingress             = "INGRESS_TRAFFIC_ALL"
  deletion_protection = false

  template {
    service_account = google_service_account.document.email
    timeout         = "30s"

    scaling {
      min_instance_count = 0
      max_instance_count = 1
    }

    containers {
      image = var.document_service_image

      env {
        name  = "GCP_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "GCP_SENSITIVE_BUCKET"
        value = google_storage_bucket.sensitive.name
      }
      env {
        name  = "GCP_FIRESTORE_DATABASE"
        value = google_firestore_database.default.name
      }

      resources {
        cpu_idle = true
        limits = {
          cpu    = "1"
          memory = "256Mi"
        }
      }
    }
  }

  depends_on = [
    google_project_service.lab_apis,
    google_service_account.document,
    google_firestore_database.default,
  ]
}

# The document-caller invoker relationship is scenario-managed. Establish it
# through an approved AegisTwin baseline reset, not a Terraform IAM resource:
# Terraform reconciliation must not restore it during Scenario 4 containment.

resource "google_cloud_run_v2_service_iam_member" "controller_run_admin" {
  count    = var.deploy_cloud_run ? 1 : 0
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.document_service[0].name
  role     = "roles/run.admin"
  member   = "serviceAccount:${google_service_account.controller.email}"
}
