# GCP migration status

Status as of 16 December 2026: **in progress; not fully validated**.

The repository contains GCP Fixture models, four scenarios, a mocked GCP workflow adapter, a private Document Service, GCP adapters and staged Terraform. Terraform's scenario-controlled `document-caller` invocation binding belongs to AegisTwin; the approved baseline is `data/baseline_permissions.json`. See [GCP setup](GCP_SETUP.md) for the ownership and deployment sequence.

## Checks performed

- The GCP Fixture evaluation completed all four scenarios and reset each. Its 46 labelled cases produced 33 true positives and 13 true negatives in that local dataset; these are fixture results, not evidence of live detection accuracy.
- The mocked GCP and Document Service fixture test selection passed. Targeted discovery, logging, analysis and IAM safety checks also passed.
- Frontend Vitest passed 50 tests; the production build succeeded.
- Terraform formatting and validation passed with the Google provider installed locally, without initializing a backend or applying any infrastructure.
- The backend suite remains partly unmigrated. The latest full run continuing past collection errors passed 356 tests and reported two collection errors. The AWS adapter and AWS-mode test modules still need conversion. They need equivalent GCP coverage; deleting or skipping them alone would not establish regression coverage.
- The complete Fixture and mocked GCP Playwright suite passed 23 tests, with five mock-only cases intentionally skipped in the Fixture project. Windows test-server teardown completed when the suite ran with the permissions needed by Playwright's `taskkill`; sandboxed teardown had hung. The latest run began before the final synthetic-drift and operator-project checks were changed; those changes have targeted backend coverage.
- Scenario 2 now waits, with a bounded cancellation-aware wait, for known analytics credentials to expire before re-enabling the protected service account for another run. The live activity requests a 60-second credential; Fixture and mocked tests use shorter simulated lifetimes. Verification keeps an account disabled if expiry happens during restoration instead of incorrectly treating that extra protection as a failed reset.
- GCP policy-read normalization now marks only explicit read methods as read-only; token minting remains security-relevant. Synthetic configuration-drift findings retain a stable event ID across repeated scans of unchanged drift. Operator validation also rejects a discovered project ID that differs from the configured project.

## Genuine GCP validation

The read-only preflight found no `gcloud` executable, application default credentials or configured project ID. A dedicated project and verified project number, billing as needed, authenticated ADC and CLI, and a reviewed Terraform plan are required. Follow [GCP setup](GCP_SETUP.md), run the read-only preflight, and separately authorize provisioning and the minimal live proof of concept. Current service allowances and billing prerequisites must be checked before deployment. No live cloud mutation was performed in this validation run.

The live adapters, evidence contract, restoration and temporary-credential behavior still require real-cloud verification. In particular, IAM etag handling across multiple operations on the same policy requires dedicated validation; do not infer live restoration success from mocked results. Conditional IAM binding mutation is currently rejected by the live adapter.
