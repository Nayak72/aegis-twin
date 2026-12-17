# AegisTwin GCP remaining work

The migration remains in progress. Consult [migration status](GCP_MIGRATION_STATUS.md) for current test results and blockers; the AWS-era work list is preserved in [the archive](archive/aws/REMAINING_WORK.md).

1. Finish the complete backend and Fixture plus mocked-GCP Playwright runs against the final code, resolve failures, and record exact results and skips in [migration status](GCP_MIGRATION_STATUS.md). The former AWS adapter and mode test modules have GCP replacements.
2. Implement and validate discovery of applicable Principal Access Boundary bindings. Until then, live discovery records partial guardrail visibility and live mutations are blocked; a standalone project alone does not establish that a principal has no PAB.
3. Verify project identity, authentication, billing and API prerequisites on the dedicated GCP project. Follow [GCP setup](GCP_SETUP.md), use a separate Terraform state and review the staged plans before provisioning.
4. Once the lab is provisioned and the live test scope is authorized, verify the minimal end-to-end workflow and record actual evidence: IAM mutations and etag handling, log delivery and attribution, containment verification, reset/rollback and temporary-credential expiry. Report partial or unknown outcomes honestly.

Live GCP validation has not yet been established by the offline and mocked checks. No production or real customer data is required for the laboratory.
