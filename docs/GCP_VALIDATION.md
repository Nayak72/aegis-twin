# AegisTwin GCP validation

Record the environment, commit or working-tree revision, date, commands, results and relevant report paths for each validation. Never report fixture or mocked results as real-cloud evidence. See [GCP_MIGRATION_STATUS.md](GCP_MIGRATION_STATUS.md) for the latest recorded status and [GCP_SETUP.md](GCP_SETUP.md) for the live deployment sequence.

## Offline checks

Fixture mode uses local synthetic data and needs no GCP credentials. From the repository root on Windows:

```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests -q
backend\.venv\Scripts\python.exe scripts\run_evaluation.py
cd frontend
npm test -- --run
npm run build
npx playwright test
```

The Playwright configuration runs both `fixture` and `gcp-mock` projects. The mock project uses an injected test adapter and scripted GCP-shaped logs, not real GCP. Its browser run requires system Chrome. On Windows, Playwright server teardown must be allowed to terminate the processes it starts; note any environment-related teardown failure instead of treating an interrupted run as passing.

Terraform formatting and offline validation check configuration syntax and provider schemas; they do not provision a lab or prove live IAM behavior. Use a separate GCP state and follow [GCP_SETUP.md](GCP_SETUP.md) before initialization or planning. Record test counts and any failures or skips; do not infer a complete pass from a targeted selection.

## Real GCP prerequisites and checks

Use a dedicated, synthetic-only lab project and verified project number, appropriate billing, enabled APIs, keyless Application Default Credentials, CLI access and permissions to read the required resources. Configure the application and Terraform with the same intended target and region. Run the read-only preflight before any provisioning or mutation:

```powershell
$LabProjectId = "your-dedicated-project-id"
backend\.venv\Scripts\python.exe scripts\gcp_preflight.py --project-id $LabProjectId
```

Review every `PASS`, `FAIL`, `UNKNOWN` and `NOT_APPLICABLE` result. A successful preflight does not prove live evidence delivery or scenario execution. Review the separate-state Terraform plan and cost implications before each staged apply, then establish the approved baseline through the authorized AegisTwin reset described in the setup guide.

Once the lab is provisioned and access is authorized, run the four scenarios through the universal workflow, one at a time, and retain their run and report IDs. For each, check live audit or service evidence attribution, analysis, the proposed containment, authorized execution, independent verification and the resulting report. Reset and independently verify the baseline between scenarios. For Scenario 2, inspect temporary-credential expiry and confirm that the analytics service account is not re-enabled prematurely. Check that protected legitimate services remain available or that a real disruption is reported accurately. Test reset and recovery after a failure in a controlled manner.

In particular, validate live IAM etags across multiple mutations of the same policy, audit-log delivery and attribution, and restoration under propagation delays. Conditional IAM binding mutations are currently rejected by the live adapter. Stop and report an unknown or failed check; do not infer success from the model or mocks. Never include bearer tokens, private keys or customer data in captured reports.
