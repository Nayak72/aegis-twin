# AegisTwin GCP migration implementation report

This report describes the GCP migration in the current repository. The implementation is **not yet fully validated against a live GCP project**. See [migration status](GCP_MIGRATION_STATUS.md) for the latest recorded test results and outstanding work, and [GCP setup](GCP_SETUP.md) for the staged provisioning procedure. The historical AWS implementation report is preserved in [the archive](archive/aws/IMPLEMENTATION_REPORT.md).

## Implemented scope

- The backend models GCP service accounts, IAM bindings, resource hierarchy, deny policies and Principal Access Boundaries. Authorization is tri-state: unresolved conditions or guardrails can result in `UNKNOWN`.
- Four GCP scenarios and synthetic fixture events exercise Cloud Storage access, service-account impersonation, Cloud Run invocation and abnormal document collection. Fixture mode runs offline; the mocked GCP adapter exercises live-style workflows without contacting cloud APIs.
- The universal workflow coordinates activation, evidence collection, detection, analysis, simulation, authorization, containment, verification and reporting. Lab Reset and rollback preserve run history and use the same coordination and recovery mechanisms.
- Scenario 2 accounts for short-lived impersonation credentials. Removing a Token Creator binding does not revoke a token already issued; transitions and reset retain appropriate temporary protection until known credentials expire or are verified safely.
- GCP adapters provide authentication, resource discovery, IAM changes, Cloud Logging/Pub/Sub event ingestion and verification probes. A private Cloud Run document service uses Firestore and Cloud Storage through its runtime identity.
- The React interface presents GCP scenarios, evidence, graph views, containment and reports. Terraform describes staged GCP resources and IAM ownership; the setup guide documents the separate GCP state and provisioning sequence.

## Validation and limits

Fixture and mocked-GCP workflows provide local regression evidence. They do not demonstrate live GCP authorization, audit delivery, propagation, restoration or availability. Terraform formatting and validation were performed offline without applying infrastructure. The latest suite counts and any outstanding test migrations are recorded in [migration status](GCP_MIGRATION_STATUS.md); do not infer a passing full suite from this report while those checks are being rerun.

Real-cloud verification still requires a dedicated project, a verified project number, billing and authentication prerequisites, a reviewed plan and the provisioned lab. In particular, multi-operation IAM etag handling, audit evidence attribution, reset/rollback and short-lived credential behavior require live confirmation. The current live adapter rejects conditional IAM binding mutations. Consult [remaining work](REMAINING_WORK.md) for the current handoff.
