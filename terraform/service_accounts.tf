data "google_project" "lab" {
  project_id = var.project_id
  depends_on = [google_project_service.lab_apis]
}

resource "google_service_account" "controller" {
  account_id   = "${var.resource_prefix}-controller"
  display_name = "AegisTwin Controller Identity (Protected)"
  description  = "Authorized AegisTwin runtime controller for discovery, approved remediation, and baseline reset."
  depends_on   = [google_project_service.lab_apis]
}

resource "google_service_account" "reports" {
  account_id   = "${var.resource_prefix}-reports"
  display_name = "AegisTwin Reporting Identity"
  description  = "Legitimate reporting workload identity; used in Scenarios 1-3 controlled deviations."
  depends_on   = [google_project_service.lab_apis]
}

resource "google_service_account" "document" {
  account_id   = "${var.resource_prefix}-document"
  display_name = "AegisTwin Document Runtime Identity (Protected)"
  description  = "Runtime identity for the private Cloud Run Document Service."
  depends_on   = [google_project_service.lab_apis]
}

resource "google_service_account" "analytics" {
  account_id   = "${var.resource_prefix}-analytics"
  display_name = "AegisTwin Analytics Identity"
  description  = "Controlled target service account for Scenario 2 impersonation."
  depends_on   = [google_project_service.lab_apis]
}

resource "google_service_account" "document_caller" {
  account_id   = "${var.resource_prefix}-document-caller"
  display_name = "AegisTwin Legitimate Document Caller"
  description  = "Authorized caller for Cloud Run Document Service (Scenario 4 identity)."
  depends_on   = [google_project_service.lab_apis]
}
