# GCP laboratory runbook

Use this runbook for the dedicated synthetic-data lab. Fixture execution and mocked-GCP tests run without a real cloud project. **Real GCP provisioning, live authorization, evidence, containment and reset remain unverified until tested in the target project.** Review [migration status](GCP_MIGRATION_STATUS.md), [setup prerequisites](GCP_SETUP.md) and the [IAM model](GCP_IAM_MODEL.md) before proceeding.

Live scenario mutation remains blocked whenever PAB discovery cannot establish a complete, empty binding result for the standalone project's controlled accounts. Existing PAB bindings and organization/folder ancestry require further discovery and modeling; do not override the uncertainty gate. The new standalone search itself requires genuine GCP verification.

## 1. Prepare and check the environment

Use a dedicated project and confirmed project number, a separate GCP Terraform state, suitable billing and enabled APIs. Set up the Google Cloud CLI and keyless Application Default Credentials as described in [GCP setup](GCP_SETUP.md). Confirm the resource target project separately from the ADC quota project. Never use production data or reuse historical AWS Terraform state.

Run the read-only preflight from the repository root (Windows):

```powershell
backend\.venv\Scripts\python.exe scripts\gcp_preflight.py --project-id "YOUR_DEDICATED_PROJECT_ID"
```

Review each `PASS`, `FAIL`, `UNKNOWN` and `NOT_APPLICABLE` result. A successful project lookup or an offline test does not verify audit delivery, IAM mutation, service availability or reset. Do not activate a live scenario with unresolved discovery, identity or guardrail checks. Keep credentials and tokens out of reports and logs.

## 2. Provision and establish a baseline

Follow the staged procedure in [GCP setup](GCP_SETUP.md): review a plan using separate state, provision base resources with Cloud Run deployment disabled, build and publish the Document Service image, then review a second plan with the image and Cloud Run deployment enabled. Use `scripts/configure_gcp.py --from-terraform` only after Terraform outputs are available; its `--live` flag enables live mutation and must be used deliberately. Check [Terraform IAM ownership](GCP_IAM_MODEL.md#ownership-and-live-mutation-limits) before reconciling state. Seeding synthetic data and provisioning are cloud mutations; inspect their targets and outputs before executing them.

Start the backend and frontend using the commands in [README](../README.md). Sign in as the operator in Live GCP mode. Review the Lab Reset preview, authorize the displayed operations and verify the approved baseline. A baseline that cannot be independently verified must remain unverified; do not proceed as if a successful model simulation proves live restoration.

## 3. Activate, observe and contain

Select a scenario and review its activation scope, targets, setup operations and restoration plan. An activation scope preview is review-only. Explicit authorization is required for live changes; if revisions, credentials or the plan change, review and authorize the updated plan. The workflow may wait for activation authorization, evidence or containment authorization. Follow the workflow through `REPORT_READY`, checking the outcome and evidence rather than relying on a progress percentage.

The evidence gate must match the controlled activity and detection to the selected live run. If evidence is missing, delayed, ambiguous or unavailable, inspect Cloud Logging, the sink and Pub/Sub health and leave containment unverified. Before authorizing containment, review the proposed exact changes, simulation and disruption, especially Scenario 4's effect on the legitimate Document Service caller. A timeout, failed probe, application error or `UNKNOWN` authorization is not proof of successful containment.

## 4. Reset and recover

Review the reset preview, including active workflow coordination, exact operations and any known temporary credential exposure. Approve the displayed reset only after reviewing scope. Reset restores approved managed bindings and performs independent checks; it does not mean every cloud permission or external resource has been verified. A reset may report `RESTORED_UNVERIFIED`, incomplete or failed when verification or operations do not complete. Use the displayed recovery information and read-only baseline reverify when appropriate; do not begin another exercise while recovery is required.

Scenario 2 tokens can outlive removal of Token Creator. The controller can retain a disabled analytics account as temporary protection and wait for known credentials to expire before re-enabling it for a transition. An unavailable original token after a restart cannot be independently tested by minting a replacement. Respect the displayed temporary-protection state and verify expiry before re-enabling; do not interpret a missing token as proof of expiry.

For an operator-driven CLI reset, see [reset_lab.py](../scripts/reset_lab.py) and its `--help`. It offers `--keep-sa-disabled` and `--coordinate-workflow`; review the preview and the consequences of either option. Preserve the run report, reset result, evidence limitations and observed disruption for the final validation record.

## 5. Local regression checks

Run the validation commands listed in [README](../README.md): the full backend suite, Fixture evaluation, frontend unit tests and build, and Playwright. The Playwright `fixture` and `gcp-mock` projects are offline integration checks. On Windows, Playwright's server teardown must be allowed to run `taskkill`; a passing set of test assertions with teardown still hung is not a completed suite. Record exact results and skips; never label mocked results as live GCP validation.
