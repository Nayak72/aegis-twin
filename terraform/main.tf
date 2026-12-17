# AegisTwin Isolated GCP Security Laboratory
#
# Ownership Contract:
#   Terraform owns: APIs, service accounts, GCS buckets, Firestore DB, Artifact Registry, Cloud Run service,
#                   Cloud Logging sink, Pub/Sub topic/subscription, and stable non-authoritative bindings.
#   AegisTwin owns: Controlled scenario IAM deviations (e.g. sensitive-bucket for reports, analytics TokenCreator,
#                   Cloud Run invoker for reports and document-caller), temporary SA disablement during containment,
#                   and Lab Reset using data/baseline_permissions.json as the approved baseline source.
#
# Staged Rollout:
#   Stage A: terraform apply -var="deploy_cloud_run=false"
#   Stage B: build & push lab/document_service container image to Artifact Registry
#   Stage C: terraform apply -var="deploy_cloud_run=true" -var="document_service_image=<repo>/<img:tag>"
