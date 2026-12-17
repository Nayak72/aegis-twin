# AegisTwin — Google Cloud Platform (GCP) Setup Prerequisites

This guide covers the exact prerequisites required to run AegisTwin in **Live GCP** mode (`AEGIS_MODE=gcp`).
Note that **Fixture mode** (`AEGIS_MODE=fixture`) operates 100% offline and requires **no** `gcloud` CLI, **no** ADC credentials, and **no** GCP project.

---

## 1. Install Google Cloud CLI (`gcloud`)

### Windows (PowerShell)
Download and run the official Google Cloud CLI installer, or install via `winget`:
```powershell
winget install Google.CloudSDK
```
Restart your terminal after installation and verify:
```powershell
gcloud version
```

If the portable CLI has been installed in this checkout, use it without changing the system PATH:
```powershell
& '.\.tools\google-cloud-sdk\bin\gcloud.cmd' version
& '.\.tools\google-cloud-sdk\bin\gcloud.cmd' auth login
& '.\.tools\google-cloud-sdk\bin\gcloud.cmd' auth application-default login
```
The preflight also checks this workspace location. The SDK files under `.tools` are local tools and are not committed.

### Linux / macOS
Follow the official Google Cloud CLI package installation for your distribution and verify:
```bash
gcloud version
```

---

## 2. Create a Dedicated GCP Project & Enable Billing

Use an **isolated, dedicated academic project** (preferably without an organization parent so standalone project rules apply). Never connect AegisTwin to production projects or real customer data.

- Suggested display name: `AegisTwin GCP Lab`
- Suggested region: `us-central1`. Eligibility varies by service and usage; review [GCP cost planning](GCP_FREE_TIER.md) and current provider terms before deployment.
- Billing: Link a billing account to enable required APIs (Cloud Run, Artifact Registry, Cloud Asset Inventory, Pub/Sub). Set a small project-specific billing budget alert (e.g., ₹100 / $1) immediately. Note that **billing alerts notify by email/Pub/Sub and do not enforce a hard spending cap**.

```powershell
# Example: create a dedicated project (globally unique ID)
$PROJECT_ID = "aegistwin-gcp-lab-<unique-suffix>"
$AegisGcloud = ".\.tools\google-cloud-sdk\bin\gcloud.cmd" # or use "gcloud" if installed on PATH
& $AegisGcloud projects create $PROJECT_ID --name="AegisTwin GCP Lab"
& $AegisGcloud config set project $PROJECT_ID
```

---

## 3. Configure Authentication (Keyless ADC + Impersonation)

AegisTwin uses **keyless authentication** via Application Default Credentials (ADC) and service account impersonation. Do **not** download long-lived JSON service account keys.

### Distinction Between CLI Auth and ADC
- `gcloud auth login` authenticates the `gcloud` CLI (and Terraform when using CLI auth or impersonation).
- `gcloud auth application-default login` stores **Application Default Credentials (ADC)** for Python client libraries (`google-auth`, `google-cloud-*`) and Terraform's `google` provider.
- **Important**: Always verify both the **resource target project** (`GCP_PROJECT_ID`) and the **ADC quota project** (`gcloud auth application-default set-quota-project`). They do not automatically synchronize.

### Windows PowerShell / Linux Commands
```powershell
$AegisGcloud = ".\.tools\google-cloud-sdk\bin\gcloud.cmd" # or use "gcloud" if installed on PATH
& $AegisGcloud auth login
& $AegisGcloud auth application-default login
& $AegisGcloud config set project $PROJECT_ID
& $AegisGcloud auth application-default set-quota-project $PROJECT_ID
```

---

## 4. Run Early Read-Only GCP Preflight

Before provisioning infrastructure or mutating policies, run the read-only preflight checker:

```powershell
backend\.venv\Scripts\python.exe scripts\gcp_preflight.py --project-id $PROJECT_ID
```
```bash
backend/.venv/bin/python scripts/gcp_preflight.py --project-id "$PROJECT_ID"
```

Review the `PASS` / `FAIL` / `UNKNOWN` / `NOT_APPLICABLE` report before running `terraform plan` or `terraform apply`.
The preflight checks project identity, billing readability, enabled API inventory and selected read access. It reports the remaining live lab checks as `UNKNOWN` until they are performed separately; a preflight result alone does not establish live scenario or reset success.

## 5. Infrastructure and scenario IAM ownership

Use a separate, empty GCP Terraform state; do not initialize this configuration against the old AWS state. Review each plan before applying it. Provision the base resources first with `deploy_cloud_run=false`, build and publish the Document Service image, then review a second plan with `deploy_cloud_run=true` and the image reference. No cloud deployment is performed by the offline tests.

Terraform owns stable infrastructure and protected bindings. AegisTwin owns the scenario-controlled Cloud Run invoker relationships, including the legitimate `document-caller` binding removed during Scenario 4. The approved baseline is `data/baseline_permissions.json`, rendered using the configured lab resource names. After provisioning, review and authorize an AegisTwin Lab Reset to establish and verify that baseline before running scenarios. Do not use Terraform to recreate scenario-controlled bindings during containment.

If a previous GCP state already tracks `google_cloud_run_v2_service_iam_member.legitimate_caller`, do not apply the resulting destroy plan blindly: review a state-ownership migration separately so the live binding is preserved when Terraform relinquishes management.
