# AegisTwin AWS-to-GCP migration

The active application and lab target a dedicated GCP project. Fixture mode uses local synthetic GCP data; live mode uses GCP IAM, Cloud Storage, Firestore, Cloud Run, Cloud Logging and Pub/Sub. This document describes the migration boundaries and does not assert that a live GCP deployment has been validated. See [GCP_MIGRATION_STATUS.md](GCP_MIGRATION_STATUS.md) for the recorded results and remaining limitations.

## Service and scenario mapping

| Historical AWS lab | Current GCP lab |
| --- | --- |
| IAM users, roles, policies and STS role sessions | IAM service accounts, allow and deny policies, role bindings and short-lived impersonation credentials |
| S3 buckets | Cloud Storage buckets |
| DynamoDB customer data | Firestore synthetic customer data |
| Lambda document function | Private authenticated Cloud Run Document Service |
| CloudTrail events, S3 fallback and SQS ingestion | Cloud Audit Logs and Cloud Run logs, a Cloud Logging sink and Pub/Sub pull subscription; Cloud Logging API fallback |
| AWS lab Terraform | Separate GCP Terraform configuration and state |

These services do not have identical authorization or token-revocation semantics. The GCP evaluator models IAM binding inheritance, deny policies, principal access boundaries and uncertainty; it does not translate AWS policies into semantically identical GCP policies.

The four canonical GCP scenarios preserve the lab's objectives while using GCP identities and operations:

| Historical scenario ID | Canonical GCP scenario ID | Current activity |
| --- | --- | --- |
| `excessive_s3_access` | `excessive_storage_access` | Reporting identity accesses sensitive Cloud Storage objects after an excessive grant. |
| `risky_role_assumption` | `risky_service_account_impersonation` | Reporting identity impersonates the analytics service account and accesses Firestore. |
| `unauthorized_lambda_permission` | `unauthorized_cloud_run_invocation` | Reporting identity invokes the Document Service after an unauthorized Cloud Run IAM grant. |
| `abnormal_data_collection` | `abnormal_data_collection` | Legitimate Document Service caller performs abnormal collection activity. |

The legacy ID mapping in `backend/app/core/scenario_registry.py` supports historical records; it is not an instruction to replay AWS evidence as GCP evidence. The current fixture definitions and events are in `data/fixtures` and `data/events`.

## State, evidence and ownership

Preserve historical AWS Terraform state, backups, audit records and any other required evidence. Use a separate GCP state and review plans in the intended project; never initialize GCP Terraform against AWS state. AWS cleanup is a separate, resource-specific reviewed action described in [AWS_DECOMMISSION_CHECKLIST.md](AWS_DECOMMISSION_CHECKLIST.md).

The database retains intentional compatibility for older records. Its migration code can associate provable historical AWS rows with an `aws:<account>:<region>` environment, keep fixture rows in `fixture:local`, and quarantine records whose environment cannot be established. Historical AWS events without a GCP provider marker are marked as AWS and must not satisfy live GCP evidence gates. Preserve backups and inspect migration results rather than relabeling old evidence to force a GCP workflow to pass.

Terraform owns stable infrastructure and protected bindings. AegisTwin owns the controlled scenario IAM changes and approved lab baseline, including the scenario-controlled `document-caller` Cloud Run invoker relationship. The baseline source is `data/baseline_permissions.json`. [GCP_SETUP.md](GCP_SETUP.md) explains the staged deployment, baseline reset and special handling for any previous GCP state that already tracks that invoker binding.

## Validation and current limits

Run backend tests, fixture evaluation, frontend tests and the complete Fixture and mocked-GCP Playwright projects as described in [GCP_VALIDATION.md](GCP_VALIDATION.md). These results are offline or mocked; they do not establish live cloud behavior. Review the current [cost-planning guide](GCP_FREE_TIER.md) and provisioning plan before enabling billable services.

For real-cloud validation, identify a dedicated project and project number, configure billing and keyless credentials, and run the read-only preflight. Review the GCP Terraform plans and deploy the synthetic lab only when the target and planned changes are authorized. Validate actual IAM operations and etags, evidence delivery and attribution, containment, service impact and reset. In Scenario 2, specifically verify that the analytics service account remains protected while a known temporary impersonation credential is still usable. The live adapter currently rejects conditional IAM binding mutations. Do not describe unknown, simulated or mocked outcomes as a successful live proof.

The last recorded preflight and test results are documented in [GCP_MIGRATION_STATUS.md](GCP_MIGRATION_STATUS.md); they are not a substitute for a fresh preflight on the intended environment.
