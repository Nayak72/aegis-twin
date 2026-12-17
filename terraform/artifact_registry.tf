# Stage A repository with cleanup policy keeping at most 3 recent images to fit within free-tier storage.
resource "google_artifact_registry_repository" "lab_repo" {
  location      = var.region
  repository_id = "${var.resource_prefix}-images"
  description   = "Container images for AegisTwin private Cloud Run Document Service"
  format        = "DOCKER"

  cleanup_policy_dry_run = false

  cleanup_policies {
    id     = "delete-untagged"
    action = "DELETE"
    condition {
      tag_state  = "UNTAGGED"
      older_than = "86400s"
    }
  }

  cleanup_policies {
    id     = "keep-recent-3"
    action = "KEEP"
    most_recent_versions {
      keep_count = 3
    }
  }

  depends_on = [google_project_service.lab_apis]
}
