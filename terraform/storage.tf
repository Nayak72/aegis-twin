# Dedicated private synthetic buckets with uniform bucket-level access and enforced public access prevention.
# GCP can retain deleted objects under the bucket's soft-delete policy. Synthetic data is bounded,
# but storage and other services can still incur charges; review current billing and allowances before deployment.

resource "google_storage_bucket" "sensitive" {
  name                        = "${var.resource_prefix}-sensitive-${var.unique_suffix}"
  location                    = upper(var.region)
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true

  depends_on = [google_project_service.lab_apis]
}

resource "google_storage_bucket" "report" {
  name                        = "${var.resource_prefix}-reports-${var.unique_suffix}"
  location                    = upper(var.region)
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true

  depends_on = [google_project_service.lab_apis]
}

# Terraform-owned baseline permissions (non-authoritative members only).
# AegisTwin manages temporary scenario deviations on sensitive-bucket for aegistwin-reports.
resource "google_storage_bucket_iam_member" "reports_baseline" {
  bucket = google_storage_bucket.report.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.reports.email}"
}

resource "google_storage_bucket_iam_member" "document_runtime_sensitive" {
  bucket = google_storage_bucket.sensitive.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:${google_service_account.document.email}"
}

resource "google_storage_bucket_iam_member" "controller_sensitive_admin" {
  bucket = google_storage_bucket.sensitive.name
  role   = "roles/storage.admin"
  member = "serviceAccount:${google_service_account.controller.email}"
}

resource "google_storage_bucket_iam_member" "controller_report_admin" {
  bucket = google_storage_bucket.report.name
  role   = "roles/storage.admin"
  member = "serviceAccount:${google_service_account.controller.email}"
}
