# Genuine GCP Audit Logs -> Logging Sink -> Pub/Sub Topic -> Pull Subscription.
# Uses bounded retention and narrow log filter to keep ingestion minimal inside Free Tier allowances.

resource "google_pubsub_topic" "audit_events" {
  name                       = "${var.resource_prefix}-audit-topic"
  message_retention_duration = "86400s" # 24h minimal retention

  depends_on = [google_project_service.lab_apis]
}

resource "google_pubsub_subscription" "audit_pull" {
  name                       = "${var.resource_prefix}-audit-sub"
  topic                      = google_pubsub_topic.audit_events.id
  ack_deadline_seconds       = 30
  message_retention_duration = "86400s"
  retain_acked_messages      = false
}

resource "google_logging_project_sink" "audit_sink" {
  name                   = "${var.resource_prefix}-audit-sink"
  destination            = "pubsub.googleapis.com/projects/${var.project_id}/topics/${google_pubsub_topic.audit_events.name}"
  unique_writer_identity = true

  filter = <<-EOT
    logName:"cloudaudit.googleapis.com" OR (resource.type="cloud_run_revision" AND resource.labels.service_name="${var.resource_prefix}-document-service")
  EOT

  depends_on = [google_project_service.lab_apis]
}

# Grant ONLY this sink's writer identity permission to publish to the audit Pub/Sub topic.
resource "google_pubsub_topic_iam_member" "sink_publisher" {
  topic  = google_pubsub_topic.audit_events.name
  role   = "roles/pubsub.publisher"
  member = google_logging_project_sink.audit_sink.writer_identity
}

# Enable Data Access audit logging strictly for the lab services needed to evidence Scenarios 1-4.
resource "google_project_iam_audit_config" "lab_audit_iam" {
  project = var.project_id
  service = "iamcredentials.googleapis.com"
  audit_log_config {
    log_type = "DATA_READ"
  }
  audit_log_config {
    log_type = "DATA_WRITE"
  }
}

resource "google_project_iam_audit_config" "lab_audit_storage" {
  project = var.project_id
  service = "storage.googleapis.com"
  audit_log_config {
    log_type = "DATA_READ"
  }
  audit_log_config {
    log_type = "DATA_WRITE"
  }
}

resource "google_project_iam_audit_config" "lab_audit_firestore" {
  project = var.project_id
  service = "firestore.googleapis.com"
  audit_log_config {
    log_type = "DATA_READ"
  }
}

resource "google_project_iam_audit_config" "lab_audit_run" {
  project = var.project_id
  service = "run.googleapis.com"
  audit_log_config {
    log_type = "DATA_READ"
  }
  audit_log_config {
    log_type = "DATA_WRITE"
  }
}
