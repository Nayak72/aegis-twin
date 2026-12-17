# One free-tier-eligible Firestore Native database in US region. PITR & scheduled backups remain disabled.
resource "google_firestore_database" "default" {
  project                           = var.project_id
  name                              = "(default)"
  location_id                       = var.region
  type                              = "FIRESTORE_NATIVE"
  delete_protection_state           = "DELETE_PROTECTION_DISABLED"
  point_in_time_recovery_enablement = "POINT_IN_TIME_RECOVERY_DISABLED"

  depends_on = [google_project_service.lab_apis]
}

# Narrow server-side Firestore IAM access for the Document runtime and Analytics SAs.
resource "google_project_iam_member" "document_firestore" {
  project = var.project_id
  role    = "roles/datastore.viewer"
  member  = "serviceAccount:${google_service_account.document.email}"
}

resource "google_project_iam_member" "analytics_firestore" {
  project = var.project_id
  role    = "roles/datastore.viewer"
  member  = "serviceAccount:${google_service_account.analytics.email}"
}
