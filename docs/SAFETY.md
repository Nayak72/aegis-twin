# Safety

All checks are enforced in backend code (`backend/app/core/safety.py`, `services/*`); the UI only mirrors them.

| Control | Enforcement |
|---|---|
| Account validation | `STS GetCallerIdentity` must equal `AEGIS_ALLOWED_ACCOUNT_ID` before every live remediation, rollback, reset and scenario run. Terraform also sets `allowed_account_ids`. |
| Resource allowlist | Only `lab-reports-user`, `lab-document-user`, `lab-analytics-role` (policies, trust, designated key) and the bucket policies of the two application buckets may be modified; ARN must equal the Terraform-derived ARN; `aegistwin=lab` tag required. Bucket policies can only be set to the approved template (or the exact snapshot on rollback). |
| Protected resources | Root, provisioning and operator identities, the Lambda execution role, CloudTrail, EventBridge, SQS and the CloudTrail bucket are never targets. The operator IAM policy itself only permits changes on the three remediable identities. |
| No arbitrary changes | Policies written must be the approved baseline document, a Deny-only `aegistwin-containment-*` policy, a predefined `aegistwin-scenario-*` policy (scenario runs only) or the exact snapshot document (rollback). The API never accepts policies or AWS commands from the client; ops come from server-side simulation rows. Keys: only the designated controlled key; remediation may only deactivate. |
| Dry run | `AEGIS_DRY_RUN=true` (default): AWS-mode remediation / scenario / rollback / reset produce previews and make **no** mutating calls (tested with Stubber and a recording adapter). |
| Human approval | Required for every containment action (strategy, targets, planned changes, environment revision, approver, expiry – default 15 min), every rollback and reset (preview token), and AWS-mode scenario runs. Never triggered automatically by an alert. |
| Staleness | Approval rejected if the environment revision differs from the simulation; execution rejected if it changed after approval. |
| Idempotency | Atomic `PENDING → RUNNING` claim prevents duplicate execution; tokens are single-use. |
| Snapshots | Previous policy documents / key status saved to `snapshots/` before execution; failure aborts the remediation. No credential material is stored. |
| Partial completion | Execution stops at first failure and is reported as PARTIAL / FAILED – never success. |
| Runtime exposure | Backend binds to 127.0.0.1; CORS restricted to the configured frontend origin. State-changing API calls require the `X-AegisTwin-Client` header, which browsers cannot add cross-site without a CORS preflight the backend refuses (CSRF guard). Optional `AEGIS_API_TOKEN` requires a bearer token on every API call; the Vite dev proxy injects it server-side so it never ships in the browser bundle. |
| Secrets | No credentials in code, `.env.example`, SQLite, snapshots, logs or reports. Session tokens in events are redacted; access key IDs are hashed for correlation. Controlled role-session credentials obtained in a live scenario are held only in process memory. |
