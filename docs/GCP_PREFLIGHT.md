# Read-only GCP preflight

The [preflight script](../scripts/gcp_preflight.py) checks local prerequisites and selected read access without intentionally mutating cloud resources. Fixture mode does not need a GCP project or credentials. For Live GCP, identify a dedicated lab project and review [GCP setup](GCP_SETUP.md) before provisioning.

From the repository root on Windows:

```powershell
backend\.venv\Scripts\python.exe scripts\gcp_preflight.py --project-id "YOUR_DEDICATED_PROJECT_ID"
backend\.venv\Scripts\python.exe scripts\gcp_preflight.py --project-id "YOUR_DEDICATED_PROJECT_ID" --json
```

On Unix-like systems, use `backend/.venv/bin/python`. The explicit `--project-id` takes precedence over `GCP_PROJECT_ID` in the process environment and `.env`. The process exit status is zero only for an overall `PASS`.

## What the script actually checks

- Whether `gcloud` is available on PATH or in the checkout's `.tools/google-cloud-sdk/bin` and can report a version, and whether Python can load Application Default Credentials (ADC).
- With a target and ADC, whether the Resource Manager project response identifies the requested active project and its project number, and whether it has a parent. A parent being present is **not** a check of ancestor IAM, deny policies or Principal Access Boundaries.
- Whether billing status and the enabled API inventory are readable, using bounded API pagination; incomplete or unreadable results are `UNKNOWN` rather than proof that resources are absent.
- Whether the identity can list a bounded sample of Cloud Storage buckets and Cloud Logging entries. These checks do not prove permissions on every lab resource.

The script explicitly records `live_lab_validation` as `UNKNOWN`: it does not verify controlled service-account access, Firestore, Cloud Run invocation, Pub/Sub delivery or restoration. The reported ADC project/quota information does not prove that the billing/quota project and the target resource project are the same. If the project or credentials are missing, the script returns early and later checks may not appear. Review the detailed checks rather than treating missing entries as passes.

`FAIL` indicates a failed required check; `UNKNOWN` indicates insufficient evidence, and `NOT_APPLICABLE` is used for a standalone project's absent parent. The overall status is `FAIL` if any check fails, otherwise `UNKNOWN` if any check is unknown. A non-failing preflight does not certify that live mutation or a scenario is safe or ready.

## From preflight to reviewed plans

Confirm the project ID and project number with the operator, check billing and required APIs, and resolve or explicitly investigate unknowns. Use a new GCP Terraform state rather than an AWS state. Follow the staged provisioning and image-deployment sequence in [GCP setup](GCP_SETUP.md), reviewing each Terraform plan and IAM ownership before applying. Then establish and independently verify the approved baseline and run the separately authorized live proof described in [GCP runbook](GCP_RUNBOOK.md).

Keep preflight, Fixture results, mocked-GCP results and any future genuine live evidence clearly labeled. Current completion and limitations are recorded in [migration status](GCP_MIGRATION_STATUS.md).
