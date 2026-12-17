# GCP laboratory threat model

The model assumes a dedicated GCP project containing synthetic Storage objects and Firestore records, a private Cloud Run document service, controlled service accounts and the AegisTwin controller. It models possible consequences of suspicious use of a controlled identity; a detection does not by itself prove credentials were stolen. The historical AWS threat model is preserved in [the archive](archive/aws/THREAT_MODEL.md).

## Scenario scope

1. A reports identity gains excessive access to sensitive Cloud Storage objects.
2. A reports identity can impersonate the analytics service account and use a short-lived credential to access Firestore.
3. An unauthorized identity can invoke the document service and indirectly reach data through its runtime service account.
4. A legitimate document-service caller collects data abnormally; containment may disrupt the legitimate service.

The twin evaluates IAM allows, applicable Deny policies, Principal Access Boundaries, supported conditions and service dependencies. It distinguishes Cloud Run invocation from impersonation of the service's runtime identity. Predictions and counterfactual simulations help compare containment options; they are not a complete model of every Google Cloud permission, condition or service behavior.

Cloud Audit Logs and application telemetry support detection and run attribution. Event delay, missing permissions, ambiguous attribution, unsupported policy semantics or incomplete ancestry can prevent a confident conclusion. The live evidence gate requires appropriate attributed evidence before live containment; simulated and replay data are identified separately.

The model does not authorize broad organization-wide changes or assume a standalone project when ancestry cannot be established. A live exercise requires the dedicated project, reviewed infrastructure and explicit scope described in [GCP setup](GCP_SETUP.md). The current implementation and live-validation status are in [migration status](GCP_MIGRATION_STATUS.md).
