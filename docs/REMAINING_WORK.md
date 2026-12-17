# AegisTwin GCP remaining work

The migration remains in progress. Consult [migration status](GCP_MIGRATION_STATUS.md) for current test results and blockers; the AWS-era work list is preserved in [the archive](archive/aws/REMAINING_WORK.md).

1. Validate the standalone project's principal-boundary binding search against genuine GCP. Existing bindings, external accounts and organization/folder ancestry remain unsupported and must stay unknown; extend discovery and enforcement modeling if those cases apply.
2. Verify project identity, authentication, billing and API prerequisites on the dedicated GCP project. Follow [GCP setup](GCP_SETUP.md), use a separate Terraform state and review the staged plans before provisioning.
3. Once the lab is provisioned and the live test scope is authorized, verify the minimal end-to-end workflow and record actual evidence: IAM mutations and etag handling, log delivery and attribution, containment verification, reset/rollback and temporary-credential expiry. Report partial or unknown outcomes honestly. Rerun the appropriate suites after subsequent changes; see [migration status](GCP_MIGRATION_STATUS.md) for current results.

Live GCP validation has not yet been established by the offline and mocked checks. No production or real customer data is required for the laboratory.
