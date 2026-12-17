# Narrowly scoped runtime permissions for aegistwin-controller (no Owner or Editor).
# Also separates controller identity from controlled scenario test identities.

resource "google_project_iam_custom_role" "aegistwin_controller_role" {
  project     = var.project_id
  role_id     = "aegistwinController"
  title       = "AegisTwin Controller Minimal Role"
  description = "Narrow permissions for AegisTwin discovery, Policy Troubleshooter checks, Cloud Run metadata, and Audit Log reading."
  stage       = "GA"

  permissions = [
    "resourcemanager.projects.get",
    "resourcemanager.projects.getIamPolicy",
    "resourcemanager.projects.searchPolicyBindings",
    "iam.roles.get",
    "iam.denypolicies.list",
    "iam.serviceAccounts.get",
    "iam.serviceAccounts.list",
    "iam.serviceAccounts.getIamPolicy",
    "iam.serviceAccounts.setIamPolicy",
    "iam.serviceAccounts.enable",
    "iam.serviceAccounts.disable",
    "cloudasset.assets.listResource",
    "policytroubleshooter.iam.troubleshoot",
    "logging.logEntries.list",
    "logging.sinks.get",
    "pubsub.subscriptions.get",
    "pubsub.subscriptions.consume",
    "run.services.get",
    "run.services.getIamPolicy",
    "run.services.setIamPolicy",
    "datastore.databases.get",
  ]
}

resource "google_project_iam_member" "controller_minimal" {
  project = var.project_id
  role    = google_project_iam_custom_role.aegistwin_controller_role.name
  member  = "serviceAccount:${google_service_account.controller.email}"
}

# Controlled impersonation grants: controller may mint short-lived credentials ONLY for controlled test SAs
# (reports and document-caller). Controlled SAs NEVER impersonate controller, document, or external admins.
resource "google_service_account_iam_member" "controller_impersonate_reports" {
  service_account_id = google_service_account.reports.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:${google_service_account.controller.email}"
}

resource "google_service_account_iam_member" "controller_impersonate_doc_caller" {
  service_account_id = google_service_account.document_caller.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:${google_service_account.controller.email}"
}

# Optional: allow the human lab operator ADC to impersonate aegistwin-controller cleanly without SA JSON keys.
resource "google_service_account_iam_member" "operator_impersonate_controller" {
  count              = var.operator_member != "" ? 1 : 0
  service_account_id = google_service_account.controller.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = var.operator_member
}
