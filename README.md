# AegisTwin

**Threat Intelligence-Driven Counterfactual Containment Planning for AWS Breaches Using a Security Digital Twin**

AegisTwin is an engineering lab prototype for *Cloud Security* and *Threat Intelligence* coursework. It models a small, isolated AWS lab as a graph ("security digital twin"), detects suspicious CloudTrail activity with a rule-based threat-intelligence engine, computes attack paths and blast radius, **simulates alternative containment actions without touching the environment**, ranks them by risk reduction vs business disruption, and – only after explicit human approval – executes the chosen action and **verifies** the real outcome.

It runs completely offline in **fixture mode** (default, no AWS account or credentials). **AWS mode** uses the same analysis code against a Terraform-provisioned lab account.

> Status (13 Dec 2026): one **universal workflow** runs every scenario end to end in exactly two modes, Fixture and
> Live AWS. All four scenarios pass in Fixture mode and against a **mocked** Live AWS backend (backend + browser
> suites). Genuine Live AWS execution is currently **blocked** by unreadable Organizations guardrails, missing operator
> read permissions and an unset operator secret — see [docs/LIVE_AWS_VALIDATION.md](docs/LIVE_AWS_VALIDATION.md) and
> [docs/IMPLEMENTATION_REPORT.md](docs/IMPLEMENTATION_REPORT.md).

**How it runs:** pick a scenario and press *Run scenario* (header, any page, or Overview). A central LabController
reserves the lab and the workflow runs every applicable stage automatically — validate environment → (authorize,
Live AWS) → restore and verify baseline → archive previous run → activate → wait for evidence → detect → analyze →
simulate → select strategy → revalidate authorization → contain → verify → immutable report. It pauses only for real
CloudTrail evidence or a containment outside the envelope you authorized. All seven pages follow the same workflow via
`GET /api/lab/context`; Lab Reset, Rollback and read-only Baseline Reverify are always available under the same
ownership rules.

## Key features
- Security digital twin (NetworkX) of IAM users/roles, S3, DynamoDB, Lambda, role sessions and application dependencies
- IAM evaluator for the lab model: identity policies, permission boundaries, session policies, SCPs, S3 bucket / Lambda resource policies, trust + permission for AssumeRole, String/Arn/Bool/Null/Date conditions on resolvable keys (incl. ABAC tags); explicit deny wins; anything unsupported or attacker-controlled → **UNKNOWN**, never "safe"
- AWS-mode independent oracle (IAM policy simulator) and monitoring-health checks
- Threat-intelligence lifecycle: 6 rules (R01–R06), source-network baselines and a local IOC list, correlation per identity / role session (with out-of-order re-attribution), weighted severity, MITRE ATT&CK mapping with justification, analyst feedback → rule-refinement suggestions
- Four controlled scenarios + normal-activity evaluation case
- Counterfactual simulator: restore approved policy (incl. role trust and bucket policy), disable designated key, targeted deny, session revocation (known or precautionary), combined plans, a simulation-only "stop application clients" baseline, and an observed-legitimate-usage impact check per strategy
- Scoring: `R = (A0−A1)/A0`, `D = Σbroken weights / Σweights`, `S = 0.7(1−R) + 0.3D`, explainable ranking
- Backend-enforced safety gate: account check, allowlist, tag/ARN match, protected identities, approved-template-only policies, approval bound to revision + expiry, snapshots, duplicate-execution guard, dry-run
- Verification by fresh discovery + controlled-identity probes; PASS / FAIL / UNKNOWN / NOT_APPLICABLE; predicted vs actual disruption
- Rollback, allowlisted lab reset, JSON / HTML incident reports, CSV evaluation export
- Local API guard (custom-header CSRF protection, optional bearer token injected by the dev proxy)
- Seven-page React dashboard (Overview, Cloud Twin, Threat Intelligence, Attack Analysis, Containment Simulator, Remediation, Reports) synchronized by one authoritative lab context

## Architecture
```text
AWS lab (IAM | S3 | DynamoDB | Lambda)  ─CloudTrail→ EventBridge → SQS ─┐
        └──────────── Boto3 discovery ─────────────────────────────────┤      (fixture mode: JSON files)
                                                                       ▼
FastAPI monolith: event normalisation → threat intelligence → digital twin → attack paths
                  → counterfactual simulator → scoring → approval gate → remediation → verification → reports
                                                                       │ SQLite
                                                                       ▼
                                                     React + Vite dashboard (polling)
```
Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Technology stack
React 19 (JavaScript) · Vite · React Router · Tailwind CSS · Lucide · Cytoscape.js · Recharts · Python 3.11+ · FastAPI · Pydantic · SQLAlchemy (sync) · SQLite · NetworkX · Boto3 · Terraform (AWS + archive providers) · Pytest + Botocore Stubber.

## Prerequisites
- Python 3.11+ (developed on 3.14)
- Node.js `^22.22.2 || ^24.15.0 || >=26.0.0` (the intersection required by Vite 8, Vitest 5 and jsdom 31; declared in `frontend/package.json` `engines`) and npm
- Terraform ≥ 1.6 and AWS CLI v2 **only** for AWS mode

## Local installation (fixture mode)
```bash
python scripts/setup_local.py          # venv + pip, npm install, .env from .env.example
```
Start the backend (bound to 127.0.0.1):
```bash
backend/.venv/Scripts/python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000   # Windows
backend/.venv/bin/python     -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000   # macOS/Linux
```
Start the dashboard: `npm --prefix frontend run dev` → <http://localhost:5173> (Vite proxies `/api` to the backend).
API docs: <http://127.0.0.1:8000/docs>.

Fixture lab state lives in `data/runtime/fixture_state.json` (recreated from `data/fixtures/baseline.json`); the database is `backend/aegistwin.db`. Delete both for a completely fresh start.

## Testing
```bash
cd backend && .venv/Scripts/python -m pytest -q        # backend suite (fixture + mocked AWS), no credentials, no network
cd frontend && npm ci && npm test && npm run build     # Vitest/RTL tests + production build (fonts are bundled: works offline)
cd frontend && npm run e2e                             # Playwright (system Chrome): fixture + mocked-AWS browser suites
python scripts/run_evaluation.py                       # universal-workflow containment cases + 46 labelled detection cases
python scripts/generate_fixtures.py                    # regenerate fixture baseline/scenarios/events (deterministic)
```
Real AWS integration tests are intentionally not part of the suite and never run automatically. The `aws-mock`
Playwright project and `test_phase7_mocked_aws_e2e.py` use an injected test adapter: they are integration tests, not
Live AWS validation. Current counts and results: [docs/IMPLEMENTATION_REPORT.md](docs/IMPLEMENTATION_REPORT.md).

## AWS integration (human-supervised)
Step-by-step Live AWS guide: [docs/LIVE_AWS_RUNBOOK.md](docs/LIVE_AWS_RUNBOOK.md). Provisioning reference: [docs/AWS_SETUP.md](docs/AWS_SETUP.md): dedicated lab account, named profiles, `terraform plan` review, approval, `terraform apply`, `scripts/configure_aws.py`, then `AEGIS_MODE=aws` with `AEGIS_OPERATOR_SECRET` set (operator sign-in) and an Organizations read path; `AEGIS_DRY_RUN=true` blocks every live mutation (fail-closed guard). Terraform commands:
```bash
cd terraform
terraform init && terraform fmt -check && terraform validate
terraform plan  -var-file=terraform.tfvars -out=lab.tfplan     # review!
terraform apply lab.tfplan                                     # only after human approval
terraform destroy -var-file=terraform.tfvars                   # cleanup (not the normal reset)
```
Normal reset is **not** destroy/recreate: use the dashboard "Lab reset…" or `python scripts/reset_lab.py`.

## Troubleshooting
| Symptom | Fix |
|---|---|
| Header shows "Backend unreachable" | Start uvicorn on 127.0.0.1:8000 |
| `stale_simulation` (409) on approve/execute | The lab changed after simulation – re-analyze and re-simulate |
| Execute button disabled | Approval missing/expired, or token not in this browser session – approve again |
| AWS mode exits at startup | `.env` missing AEGIS_ALLOWED_ACCOUNT_ID / resource names – run `scripts/configure_aws.py` |
| No live events | CloudTrail→EventBridge delivery takes minutes; use "Replay events" as a labelled fallback |

## Safety limitations
Lab-only, same-account, dummy data, restricted IAM model, heuristic severity, manual dependency model, no production readiness. Read [docs/SAFETY.md](docs/SAFETY.md) and [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Implementation checklist
| Phase | Status |
|---|---|
| 0 Foundation (structure, config, SQLite, schemas, fixture mode) | ✅ done |
| 1 Lab model & Terraform | ✅ `terraform fmt` + `validate` pass, lock file committed · no live provisioning yet |
| 2 Digital twin & attack paths | ✅ tested |
| 3 Threat intelligence | ✅ tested |
| 4 Counterfactual simulation & scoring | ✅ tested |
| 5 Approval, remediation, verification, rollback, reset | ✅ tested (fixture) |
| 6 React dashboard (6 pages) | ✅ built and exercised in a browser |
| 7 AWS adapters | ✅ implemented · tested with Botocore Stubber only |
| 8 Evaluation & documentation | ✅ fixture evaluation generated |
| 9 Live AWS integration | ✅ lab provisioned (ap-southeast-2); Scenario 3 run live end to end (detect → remediate → verify → rollback → reset) · other scenarios not yet run live |


## Scenario workspaces: lifecycle guarantees (fixture-verified)

- Exactly four permanent scenarios. Reads resolve explicit run → active run → latest archived run, so an archived
  scenario stays readable (historical, read-only); mutations require the active run.
- Legacy `/api/incidents/{id}/…` workflow routes delegate to the scenario workspace for scenario-owned incidents (same
  ownership, revision and binding checks) and reject scenario-less incidents unless `AEGIS_LEGACY_INCIDENT_WORKFLOW=true`.
- Every simulation stores its environment, evidence, threat-context and dependency revisions plus known-session context;
  approval and execution re-validate them. Invalidations are committed even when the request returns a conflict.
- Evidence is attributed at ingestion (exercise tag, or run window + related identity); late evidence for an archived run
  is recorded as a supplement and never rewrites its frozen report.
- Reset and scenario switching keep known, still-valid controlled role sessions contained (revoke-older-sessions deny)
  and only report a verified baseline when configuration, sessions and legitimate services all pass.
- AWS activation is one approved, digest-bound operation (restore → verify → archive → set up); a dry run changes nothing
  and does not archive the active run. Interrupted operations are reconciled at startup as FAILED + recovery required.
- **Live AWS behaviour remains unverified** until the authorised, human-supervised tests are performed.

Local preview without touching AWS: use the `backend-fixture` launch configuration (fixture mode, separate SQLite file).

### Approvals, reset verification and evidence (V3)

- Activation and reset previews store the exact operations, the frozen session-restriction cutoff, the environment
  revision, the known-session revision, the active run and the account. Execution runs only those stored operations and
  rejects the preview (persisted as STALE/EXPIRED) if any of them changed - a new role session invalidates it.
- Reset results separate configuration restoration, modelled containment, known-session containment and actual service
  availability. Fixture mode uses simulated probes; AWS mode uses the designated lab identities with bounded retries.
  Missing test credentials/network errors are UNKNOWN: the result is `RESTORED_UNVERIFIED`, never a verified baseline.
- Graph comparisons use a tri-state exposure model (REACHABLE / NOT_REACHABLE / UNKNOWN). Incomplete discovery is
  considered before any other cause; a relationship is BLOCKED only when a deny that covers its action and resource
  (and supported condition) explains it. Actual graphs are "verified" only when security verification passed.
- Live (untagged) CloudTrail events are assigned to a run only when exactly one run is supported by its window,
  related identity/sessions and target scope; ambiguous events stay unclassified. Incidents owned by archived runs are
  never extended by new detections.

| Test layer | Where | Status |
|---|---|---|
| Fixture | `backend/tests/*` | automated |
| Mocked AWS (recording adapter) | `backend/tests/test_v3_safety.py`, `test_safety.py`, `test_aws_adapters.py` | automated |
| Live AWS | manual, opt-in, human-supervised (`docs/AWS_SETUP.md`) | **not yet performed** |
