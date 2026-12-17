# GCP migration status

Status as of 17 December 2026: **in progress; not fully validated**.

The repository contains GCP Fixture models, four scenarios, a mocked GCP workflow adapter, a private Document Service, GCP adapters and staged Terraform. Terraform's scenario-controlled `document-caller` invocation binding belongs to AegisTwin; the approved baseline is `data/baseline_permissions.json`. See [GCP setup](GCP_SETUP.md) for the ownership and deployment sequence.

## Checks performed

- The GCP Fixture evaluation completed all four scenarios and reset each. Its 46 labelled cases produced 33 true positives and 13 true negatives in that local dataset; these are fixture results, not evidence of live detection accuracy.
- The mocked GCP and Document Service fixture test selection passed. Targeted discovery, logging, analysis and IAM safety checks also passed.
- Frontend Vitest passed 51 tests; the production build succeeded.
- Terraform formatting and validation passed with the Google provider installed locally, without initializing a backend or applying any infrastructure.
- The full backend and Document Service suite passed 416 tests after replacing the two remaining AWS adapter and mode test modules with GCP coverage. Deny-policy pagination, IAM etag sequencing and conservative PAB discovery were included. The additive PAB and incomplete-visibility edge-case changes were made after the run began and passed a focused 20-test suite.
- The complete Fixture and mocked GCP Playwright suite passed 23 tests, with five mock-only cases intentionally skipped in the Fixture project. Each project covered 28 scenario/page combinations, 12 ordered transitions, four same-scenario reruns and four resets. A previous run encountered an expired temporary credential between reset preview and approval, correctly rejected as stale; the browser helper now requests and approves a fresh preview for that specific error. Windows test-server teardown completed with permission to run `taskkill`; sandboxed teardown had hung.
- Scenario 2 now waits, with a bounded cancellation-aware wait, for known analytics credentials to expire before re-enabling the protected service account for another run. The live activity requests a 60-second credential; Fixture and mocked tests use shorter simulated lifetimes. Verification keeps an account disabled if expiry happens during restoration instead of incorrectly treating that extra protection as a failed reset.
- GCP policy-read normalization now marks only explicit read methods as read-only; token minting remains security-relevant. Synthetic configuration-drift findings retain a stable event ID across repeated scans of unchanged drift. Operator validation also rejects a discovered project ID that differs from the configured project.

## Genuine GCP validation

The user identified the dedicated project `aegistwin-gcp-lab` and stated that billing is enabled. A checksum-verified portable Google Cloud CLI 596.0.0 is installed under `.tools` and passed the preflight executable check. The most recent preflight found no Application Default Credentials; project number, billing, enabled APIs and access have not been independently verified. Follow [GCP setup](GCP_SETUP.md), authenticate, run the read-only preflight, and review a separate-state Terraform plan before provisioning. No live cloud mutation was performed in this validation run.

Live discovery can confirm an empty PAB binding search for a standalone project's controlled accounts, but the search has not been validated against real GCP. Any existing binding, unreadable search, external account or organization/folder ancestry remains unknown and blocks live mutation. The live adapters, evidence contract, restoration and temporary-credential behavior still require real-cloud verification. IAM etag handling across multiple operations on the same policy has mocked coverage but requires live validation. Conditional IAM binding mutation is currently rejected by the live adapter.
