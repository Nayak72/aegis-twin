# AegisTwin

AegisTwin is a security digital-twin laboratory for evaluating counterfactual containment strategies. The current migration targets Google Cloud IAM, Cloud Storage, Firestore and a private Cloud Run Document Service. A FastAPI controller coordinates the workflow, a local SQLite database records its state, and the React dashboard displays the evidence, analysis, simulation, verification and reports.

**Migration status:** Fixture and mocked GCP workflows exist, and the legacy AWS adapter test modules have GCP replacements. Full-suite results and genuine GCP validation are tracked separately in [migration status](docs/GCP_MIGRATION_STATUS.md). See [GCP setup](docs/GCP_SETUP.md) for live prerequisites. The previous AWS README is preserved in [the AWS archive](docs/archive/aws/README.md).

## Local Fixture mode

Fixture mode uses synthetic data and does not require GCP credentials. Use the environment template in `.env.fixture.example`, and set `AEGIS_MODE=fixture`. On Windows, with the existing Python virtual environment and frontend dependencies installed:

```powershell
backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

In a second terminal:

```powershell
cd frontend
npm run dev
```

Select a scenario in the dashboard and run it through the shared workflow. The four scenarios cover excessive Storage access, service-account impersonation, unauthorized Cloud Run invocation and abnormal data collection by the legitimate Document Service caller. Reset restores the approved baseline and archives the active run.

## Live GCP prerequisites

Live mode requires a dedicated project and project number, appropriate billing and API configuration, Google Cloud CLI, application default credentials, a reviewed separate Terraform state and a provisioned laboratory. Follow [docs/GCP_SETUP.md](docs/GCP_SETUP.md). Review a Terraform plan before any apply or live policy mutation. Automated mock results do not demonstrate that the live environment works.

## Validation commands

```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests -q
backend\.venv\Scripts\python.exe scripts\run_evaluation.py
cd frontend
npm test -- --run
npm run build
npx playwright test
```

For Terraform, run `terraform fmt -check -recursive` and `terraform validate` in `terraform` after initializing its provider with `terraform init -backend=false`. Do not initialize GCP against historical AWS state. Historical state, local databases and backups are excluded from version control.
