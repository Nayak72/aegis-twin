output "project_id" {
  value = var.project_id
}

output "project_number" {
  value = data.google_project.lab.number
}

output "region" {
  value = var.region
}

output "controller_service_account" {
  value = google_service_account.controller.email
}

output "reports_service_account" {
  value = google_service_account.reports.email
}

output "document_service_account" {
  value = google_service_account.document.email
}

output "analytics_service_account" {
  value = google_service_account.analytics.email
}

output "document_caller_service_account" {
  value = google_service_account.document_caller.email
}

output "sensitive_bucket" {
  value = google_storage_bucket.sensitive.name
}

output "report_bucket" {
  value = google_storage_bucket.report.name
}

output "firestore_database" {
  value = google_firestore_database.default.name
}

output "artifact_registry_repository" {
  value = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.lab_repo.repository_id}"
}

output "document_service" {
  value = "${var.resource_prefix}-document-service"
}

output "document_service_url" {
  value = var.deploy_cloud_run ? google_cloud_run_v2_service.document_service[0].uri : ""
}

output "logging_sink" {
  value = google_logging_project_sink.audit_sink.name
}

output "pubsub_topic" {
  value = google_pubsub_topic.audit_events.name
}

output "pubsub_subscription" {
  value = google_pubsub_subscription.audit_pull.name
}
