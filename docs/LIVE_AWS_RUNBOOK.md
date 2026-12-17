# AegisTwin — Live AWS Runbook

> Historical AWS-era material: This document describes the retired AWS implementation and may not apply to GCP. See [GCP architecture](ARCHITECTURE.md), [GCP setup](GCP_SETUP.md), and [migration status](GCP_MIGRATION_STATUS.md).

A step-by-step guide to running the whole project against the real AWS lab: prerequisites, one-time setup, the checks
to run before you change anything, running all four scenarios, resetting between them, recovering from problems and
returning the lab to a safe state.

> **Read this first.** Live AWS mode changes real IAM configuration in your lab account (it adds and removes inline
> policies and resource policies, and can deactivate or reactivate the designated test keys). Every change is
> restricted to the allowlisted lab resources and requires your explicit authorization in the UI, but it is still a
> real change. Use a dedicated lab account only. Never point AegisTwin at a production account.

Related documents: [AWS_SETUP.md](AWS_SETUP.md) (provisioning reference), [SAFETY.md](SAFETY.md) (controls),
[LIVE_AWS_VALIDATION.md](LIVE_AWS_VALIDATION.md) (latest preflight results), [DEMO_GUIDE.md](DEMO_GUIDE.md).

---

## Contents

1. [How Live AWS mode works](#1-how-live-aws-mode-works)
2. [Current status of this lab and what blocks it](#2-current-status-of-this-lab-and-what-blocks-it)
3. [Prerequisites](#3-prerequisites)
4. [One-time local setup](#4-one-time-local-setup)
5. [AWS CLI profiles](#5-aws-cli-profiles)
6. [Provision the lab with Terraform (skip if already provisioned)](#6-provision-the-lab-with-terraform-skip-if-already-provisioned)
7. [Grant the operator's missing read permissions](#7-grant-the-operators-missing-read-permissions)
8. [Make Organizations guardrails readable](#8-make-organizations-guardrails-readable)
9. [Configure `.env` for Live AWS](#9-configure-env-for-live-aws)
10. [Preflight checks (read-only)](#10-preflight-checks-read-only)
11. [Start AegisTwin](#11-start-aegistwin)
12. [Sign in as the operator](#12-sign-in-as-the-operator)
13. [Run a scenario end to end](#13-run-a-scenario-end-to-end)
14. [The four scenarios: what to expect](#14-the-four-scenarios-what-to-expect)
15. [Between scenarios: Lab Reset](#15-between-scenarios-lab-reset)
16. [Recovery, rollback and cancellation](#16-recovery-rollback-and-cancellation)
17. [Reports and evidence](#17-reports-and-evidence)
18. [Shut down and return to a safe state](#18-shut-down-and-return-to-a-safe-state)
19. [Troubleshooting](#19-troubleshooting)
20. [Recording a genuine Live AWS validation](#20-recording-a-genuine-live-aws-validation)

---

## 1. How Live AWS mode works

AegisTwin has exactly two modes, selected by `AEGIS_MODE` in `.env`:

| Mode | What it touches |
|---|---|
| `fixture` | Nothing in AWS. An offline model of the lab. |
| `aws` (Live AWS) | The Terraform-provisioned lab account, through the restricted operator profile. |

Both modes run the same **universal workflow**. In Live AWS mode one *Run scenario* action performs:

```text
VALIDATING_ENVIRONMENT            fresh discovery, STS identity, preconditions, Organizations guardrails, dry-run guard
WAITING_FOR_ACTIVATION_AUTH.      only if you did not authorize in the run dialog (normally skipped)
VALIDATING_ACTIVATION_AUTH.       authorization re-checked: operator session, AWS principal, revisions, digest, expiry
RESTORING_BASELINE                removes scenario/containment policies, restores approved ones      (AWS change)
VERIFYING_BASELINE                rediscovery + live probes of legitimate services and known sessions
ARCHIVING_PREVIOUS_RUN            the previous run becomes read-only history with a frozen report
ACTIVATING_SCENARIO               applies the scenario's lab-only policy, runs controlled activity   (AWS change)
CAPTURING_ATTACK_STATE            snapshot of the configured attack state
WAITING_FOR_EVIDENCE              waits for REAL CloudTrail events of this run (EventBridge -> SQS, S3 logs)
DETECTING_THREATS                 rules R01–R06, MITRE mapping, IOCs
ANALYZING_ATTACK_PATHS            attack paths and blast radius
SIMULATING_STRATEGIES             counterfactual simulation of every containment strategy
SELECTING_STRATEGY                lowest-score eligible complete strategy
VALIDATING_CONTAINMENT_AUTH.      the containment must fit the envelope you authorized (else it pauses)
WAITING_FOR_CONTAINMENT_AUTH.     only if the containment is outside your envelope
EXECUTING_CONTAINMENT             allowlisted containment, journalled before each call               (AWS change)
VERIFYING_OUTCOME                 fresh discovery + live security and service probes
GENERATING_REPORT -> REPORT_READY immutable report revision (JSON + HTML, same digest)
```

The workflow pauses **only** for real CloudTrail evidence or for an authorization it does not already have. It never
synthesizes evidence or results.

**Safety model.**
- A Live AWS workflow cannot start without all of the following:
  - an authenticated operator session;
  - `AEGIS_DRY_RUN=false`;
  - a validated STS operator identity in the allowed account;
  - **fully readable Organizations guardrails**.
- `AEGIS_DRY_RUN=true` is a fail-closed guard, not a preview mode: every mutation is refused with `409 dry_run_blocked`.
- Only one workflow, reset or rollback can own the lab at a time. This holds across browser tabs, enforced server-side.
- If the backend stops in the middle of an AWS change, that change is marked `UNCERTAIN` and never retried
  automatically. The lab shows **Recovery required** until you run a Lab Reset.

---

## 2. Current status of this lab and what blocks it

A read-only preflight on 13 December 2026 (lab account `533011766672`, region `ap-southeast-2`) gave these results.

| Area | Status |
|---|---|
| Operator identity, test profiles, lab resources, CloudTrail logging, EventBridge rules, SQS, S3 log delivery | PASS |
| `cloudtrail:GetEventSelectors`, `cloudtrail:DescribeTrails`, `events:ListTargetsByRule` for the operator | **Denied** (fix: [section 7](#7-grant-the-operators-missing-read-permissions)) |
| Organizations SCP/RCP ancestry (Root → OU → Account) | **Denied** → every live workflow ends `BLOCKED (authorization_guardrails_unknown)` (fix: [section 8](#8-make-organizations-guardrails-readable)) |
| `AEGIS_OPERATOR_SECRET` | **Not set** → every live mutation fails closed (fix: [section 9](#9-configure-env-for-live-aws)) |

All three must be resolved before a genuine Live AWS run. Sections 7–9 explain how. The lab itself is already
provisioned, so you can skip section 6.

---

## 3. Prerequisites

| Tool | Version | Check |
|---|---|---|
| Python | 3.11+ (the venv here uses 3.14) | `python --version` |
| Node.js | `^22.22.2`, `^24.15.0` or `>=26` | `node --version` |
| AWS CLI | v2 | `aws --version` |
| Terraform | 1.6+ (this repo was validated with 1.17.2) | `terraform version` |
| A dedicated AWS lab account | — | not shared with anything else |

You also need:

- An IAM identity that can provision the lab (profile `aegistwin-provisioner`). This is used for Terraform only, never
  by the app.
- Someone who administers your AWS Organization, for [section 8](#8-make-organizations-guardrails-readable).

---

## 4. One-time local setup

Run from the repository root (`D:\cloud`):

```powershell
python scripts/setup_local.py
```

This creates `backend\.venv`, installs backend and frontend dependencies, and creates `.env` from `.env.example` if it
doesn't exist yet. It reads no AWS credentials.

Optional sanity check before touching AWS: the full offline suites should pass.

```powershell
backend\.venv\Scripts\python.exe -m pytest backend\tests -q
```

```powershell
npm --prefix frontend test
```

---

## 5. AWS CLI profiles

The app never stores AWS credentials. It uses named profiles from your AWS CLI configuration:

| Profile | Identity | Used for |
|---|---|---|
| `aegistwin-provisioner` | an admin-capable identity in the lab account | Terraform only |
| `aegistwin-operator` | IAM user `aegistwin-lab-operator` (restricted) | all backend discovery and approved changes |
| `aegistwin-reports-test` | IAM user `aegistwin-lab-reports-user` | controlled scenario activity and verification probes |
| `aegistwin-document-test` | IAM user `aegistwin-lab-document-user` | controlled scenario activity and verification probes |
| `aegistwin-org-read` (optional, [section 8](#8-make-organizations-guardrails-readable)) | a read-only role in the management or a delegated-administrator account | Organizations SCP/RCP visibility |

If the operator and test users don't have access keys yet, create them yourself. Terraform deliberately creates
none, so no secrets end up in Terraform state:

```powershell
aws iam create-access-key --user-name aegistwin-lab-operator --profile aegistwin-provisioner
```

```powershell
aws configure --profile aegistwin-operator
```

Repeat for `aegistwin-lab-reports-user` → `aegistwin-reports-test` and `aegistwin-lab-document-user` →
`aegistwin-document-test`.

Check that each profile resolves to the expected identity:

```powershell
aws sts get-caller-identity --profile aegistwin-operator
```

```powershell
aws sts get-caller-identity --profile aegistwin-reports-test
```

```powershell
aws sts get-caller-identity --profile aegistwin-document-test
```

---

## 6. Provision the lab with Terraform (skip if already provisioned)

This lab is already provisioned (`terraform/terraform.tfstate` exists). For a new lab:

```powershell
cd terraform
Copy-Item example.tfvars terraform.tfvars   # then set account_id, region, unique_suffix
terraform init
terraform fmt -check
terraform validate
terraform plan -var-file=terraform.tfvars -out=lab.tfplan
```

Review every resource in the plan (about 40: IAM users and roles, buckets, the DynamoDB table, the Lambda, the trail,
EventBridge rules and the SQS queue). Apply only after you have reviewed it:

```powershell
terraform apply lab.tfplan
```

Then import the outputs into `.env`:

```powershell
terraform output -json > ..\data\runtime\tf_outputs.json
cd ..
backend\.venv\Scripts\python.exe scripts\configure_aws.py data\runtime\tf_outputs.json --verify
```

`configure_aws.py` fills the resource names, `SQS_QUEUE_URL`, `CLOUDTRAIL_NAME`, `EVENTBRIDGE_RULE_NAMES`, the account
and the region. It does **not** switch the mode or disable the dry-run guard.

---

## 7. Grant the operator's missing read permissions

`terraform/iam.tf` already contains read-only additions to the operator policy:

- `cloudtrail:DescribeTrails` and `cloudtrail:GetEventSelectors`
- `events:ListTargetsByRule`
- `lambda:GetFunctionConfiguration`
- `organizations:DescribeOrganization`, `ListRoots` and `ListParents`

They have **not** been applied. AegisTwin never runs `terraform apply` itself.

```powershell
cd terraform
terraform plan -var-file=terraform.tfvars -out=lab.tfplan
```

> The `lab.tfplan` file in the folder is from an earlier plan. Always generate a fresh plan before applying.

The plan should show **only** an in-place update of the operator's IAM policy document. If it shows anything else
(replacements, deletions, drift in other resources), stop and investigate before applying.

```powershell
terraform apply lab.tfplan
cd ..
```

IAM changes can take a minute or two to propagate. Verify:

```powershell
aws cloudtrail get-event-selectors --trail-name <CLOUDTRAIL_NAME> --profile aegistwin-operator
```

```powershell
aws events list-targets-by-rule --rule <one EVENTBRIDGE_RULE_NAMES entry> --profile aegistwin-operator
```

> Adding `organizations:*` read actions to a **member** account's operator usually does **not** make the Root/OU
> policies readable. Organizations only answers those calls from the management account or a delegated
> administrator. That is what [section 8](#8-make-organizations-guardrails-readable) is for.

---

## 8. Make Organizations guardrails readable

**Why this matters.** Before any automatic Live AWS change, AegisTwin must know every service control policy (SCP) and
resource control policy (RCP) that applies to the lab account, at every level: Root → OU(s) → Account. If any level is
unreadable, "allowed" decisions become `UNKNOWN`. The workflow then ends `BLOCKED (authorization_guardrails_unknown)`
by design, rather than guessing.

Your lab account belongs to an Organization (all features enabled) and is **not** the management account, so it cannot
read its own ancestry. Ask your Organization administrator for **one** of the following.

### Option A — a read-only role in the management account (simplest)

The administrator creates a role (for example `AegisTwinOrgReadOnly`) in the **management account**:

- **Permissions** (read-only):

  ```json
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": [
        "organizations:DescribeOrganization",
        "organizations:DescribeAccount",
        "organizations:ListRoots",
        "organizations:ListParents",
        "organizations:ListPoliciesForTarget",
        "organizations:DescribePolicy"
      ],
      "Resource": "*"
    }]
  }
  ```

- **Trust policy**: allows `arn:aws:iam::<LAB_ACCOUNT_ID>:user/aegistwin-lab-operator` to `sts:AssumeRole`.
  Optionally require an external ID.

### Option B — a delegated administrator for Organizations policy management

The administrator registers a tooling or security account as a delegated administrator for policy management (an
Organizations resource-based delegation policy). In that account you create a role with the same read-only actions.
See the AWS Organizations documentation on *delegated administrator for AWS Organizations*.

### Configure the profile

Add the role to your AWS CLI config (`%UserProfile%\.aws\config`):

```ini
[profile aegistwin-org-read]
role_arn = arn:aws:iam::<MANAGEMENT_OR_DELEGATED_ACCOUNT_ID>:role/AegisTwinOrgReadOnly
source_profile = aegistwin-operator
region = ap-southeast-2
```

Verify that it can see the lab account's ancestry:

```powershell
aws organizations describe-organization --profile aegistwin-org-read
```

```powershell
aws organizations list-roots --profile aegistwin-org-read
```

```powershell
aws organizations list-parents --child-id <LAB_ACCOUNT_ID> --profile aegistwin-org-read
```

```powershell
aws organizations list-policies-for-target --target-id <LAB_ACCOUNT_ID> --filter SERVICE_CONTROL_POLICY --profile aegistwin-org-read
```

Then set it in `.env` (see the next section):

```dotenv
AEGIS_ORG_READ_PROFILE=aegistwin-org-read
AEGIS_EXPECTED_ORG_ID=o-xxxxxxxxxx      # the Id from describe-organization (recommended)
```

How AegisTwin validates the profile:

- The read profile's own account does **not** need to be the lab account.
- It is accepted only if `DescribeAccount` on the lab account succeeds and returns `ACTIVE`, which proves the lab
  account is inside that profile's organization.
- If `AEGIS_EXPECTED_ORG_ID` is set, the organization ID must also match it.

Policy types come from `ListRoots` → `PolicyTypes`:

| Status | Effect |
|---|---|
| `ENABLED` | Evaluated at every level |
| Confirmed disabled (absent or `DISABLED`) | Ignored; does not block |
| `PENDING_ENABLE` / `PENDING_DISABLE`, or unreadable | `UNKNOWN`; blocks Live AWS execution |

---

## 9. Configure `.env` for Live AWS

Edit `.env` in the repository root. Keep a backup first:

```powershell
Copy-Item .env ".env.bak-$(Get-Date -Format yyyyMMddHHmmss)"
```

Settings that matter for Live AWS (resource names come from `configure_aws.py`):

```dotenv
# --- Mode -------------------------------------------------------------------------------
AEGIS_MODE=aws
AEGIS_DRY_RUN=false                 # true = fail-closed guard: every AWS change is refused
REQUIRE_HUMAN_APPROVAL=true         # always enforced regardless of this value

# --- AWS --------------------------------------------------------------------------------
AWS_REGION=ap-southeast-2
AWS_PROFILE=aegistwin-operator      # restricted operator; never the provisioner
AEGIS_ALLOWED_ACCOUNT_ID=<12-digit lab account id>
AEGIS_REPORTS_TEST_PROFILE=aegistwin-reports-test
AEGIS_DOCUMENT_TEST_PROFILE=aegistwin-document-test
REPORTS_USER_ACCESS_KEY_ID=<access key ID only, not the secret>
DOCUMENT_USER_ACCESS_KEY_ID=<access key ID only, not the secret>

# --- Operator authentication (REQUIRED for Live AWS mutations) ---------------------------
AEGIS_OPERATOR_SECRET=<a long random secret you choose>
AEGIS_SESSION_TTL_SECONDS=3600      # optional; operator session lifetime

# --- Organizations guardrails (REQUIRED for this lab, see section 8) ---------------------
AEGIS_ORG_READ_PROFILE=aegistwin-org-read
AEGIS_EXPECTED_ORG_ID=o-xxxxxxxxxx

# --- Monitoring -------------------------------------------------------------------------
EVENT_POLL_ENABLED=true
CLOUDTRAIL_GLOBAL_REGIONS=us-east-1,ap-southeast-2   # IAM events are emitted in us-east-1
AEGIS_EXPECTED_SOURCE_CIDRS=auto    # learn the networks you operate from (optionally ",<fixed CIDR>")
LIVE_EVIDENCE_TIMEOUT_SECONDS=1800  # how long a run waits for real CloudTrail evidence
LIVE_EVIDENCE_POLL_SECONDS=5
APPROVAL_TTL_SECONDS=900            # authorization expiry (15 min)

# --- Backend / frontend -----------------------------------------------------------------
BACKEND_HOST=127.0.0.1
BACKEND_PORT=8000
FRONTEND_URL=http://localhost:5173  # must equal the URL you open in the browser (Origin check)
# DATABASE_URL=                     # leave unset: Live AWS uses backend/aegistwin_aws.db
```

Generate a strong operator secret, for example:

```powershell
backend\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(32))"
```

Keep it somewhere safe (a password manager). It is the password you type in the UI's **Operator sign-in**. Never commit
`.env`; it is already in `.gitignore`.

Notes:

- `AEGIS_API_TOKEN` is optional. If you set it, every API call needs `Authorization: Bearer <token>`. The Vite dev proxy
  adds this header only if `AEGIS_API_TOKEN` is also set in the shell that starts Vite. Leave it empty unless you
  need it.
- Each mode has its own database. On first start after an upgrade, the backend writes a WAL-safe backup
  (`backend\aegistwin_aws.db.bak-<timestamp>`) before migrating.
- Only **one** AWS-mode backend may run at a time. The SQS consumer and the CloudTrail log poller share the database.

---

## 10. Preflight checks (read-only)

Do these before the first live run and before any demonstration. None of them changes AWS.

**1. CLI identity and region:**

```powershell
aws sts get-caller-identity --profile aegistwin-operator
```

**2. Start the backend** ([section 11](#11-start-aegistwin)), then open these read-only endpoints in a browser:

| URL | Expect |
|---|---|
| `http://127.0.0.1:8000/api/health` | `{"status":"ok"}` |
| `http://127.0.0.1:8000/api/status` | `mode: aws`, `aws_connection: connected`, `dry_run: false`, a recent `last_discovery` |
| `http://127.0.0.1:8000/api/monitoring/health?detailed=true` | `status: PASS`. Trail logging, both EventBridge rules enabled, SQS reachable, event selectors and rule targets PASS (after section 7), global log regions `us-east-1` and `ap-southeast-2`. Identity checks: operator and both test profiles PASS. |
| `http://127.0.0.1:8000/api/lab/context` | `lab_health: BASELINE_VERIFIED`, `guardrail_visibility: complete`, `dry_run_blocked: false` |

**3. Guardrails.** In `/api/lab/context`, `guardrail_visibility` must be `complete` (or `not_in_organization` for an
account outside any organization). `unavailable` or `observed_only` means Live AWS runs will be blocked; go back to
[section 8](#8-make-organizations-guardrails-readable).

**4. Optional cross-check with AWS's IAM policy simulator** (read-only; learns SCP denials):

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/monitoring/guardrail-sweep -Headers @{ 'X-AegisTwin-Client' = 'cli' }
```

**5. SQS backlog.** The preflight saw a backlog of about 30 old messages. The backend consumes them on start. Events
that happened before a run are never attributed to it, so they are safe, but a large backlog delays processing.
Check `SQS queue backlog` in the monitoring health and wait until it is near zero before the first run.

---

## 11. Start AegisTwin

Use two terminals, both started in `D:\cloud`.

**Terminal 1 — backend** (single worker; do not add `--reload` or `--workers`):

```powershell
backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

On startup the backend:

1. migrates the database (with a backup);
2. reconciles any interrupted workflows or resets (interrupted AWS changes become `UNCERTAIN`; nothing is retried);
3. runs a fresh discovery;
4. validates the operator identity;
5. starts the SQS consumer and the CloudTrail S3 log poller.

**Terminal 2 — frontend:**

```powershell
npm --prefix frontend run dev
```

Open **http://localhost:5173**. The header should show:

- the mode indicator: **AWS connected · live execution**;
- lab health: **Baseline verified**;
- **Monitoring connected**;
- a **Sign in** link.

If port 8000 is taken, set `BACKEND_PORT` in `.env` and start the frontend with the backend address:

```powershell
$env:AEGIS_BACKEND = 'http://127.0.0.1:8001'; npm --prefix frontend run dev
```

---

## 12. Sign in as the operator

Click **Sign in** in the header. Enter:

- an operator name (recorded in every authorization and report);
- the `AEGIS_OPERATOR_SECRET` value.

How the session works:

- It is an HttpOnly, SameSite=Strict cookie; nothing is stored in browser storage.
- It expires after `AEGIS_SESSION_TTL_SECONDS` (default 1 hour). If it expires, mutations fail with
  `operator_session_invalid` and the sign-in dialog reopens.
- After five failed logins within a minute, further attempts are refused (`429 login_rate_limited`) for a minute.
- **Sign out** (icon next to your name) revokes the session server-side.

Reports record `auth_method = shared_operator_secret`. This is an honest label: it is a shared secret, not SSO or MFA.

---

## 13. Run a scenario end to end

### 13.1 Start

1. Choose a scenario with the header selector (or on **Overview**). Selecting only *views* a scenario; it never runs
   anything.
2. Click **Run scenario** (header, any page) or the row's **Run scenario** on Overview.
3. The **Run scenario … in Live AWS** dialog loads a server-side preview:
   - **Blockers**: if any are listed, nothing will be changed. Fix them first (see [section 19](#19-troubleshooting)).
   - **Baseline restoration** and **Scenario setup**: the exact IAM changes that will be made.
   - **Known controlled sessions**: role sessions from earlier runs (for example Scenario 2) that stay contained.
   - **Expected legitimate-service disruption**: shown for Scenario 4.
   - **Containment authorization envelope**:
     - *Pre-authorize containment within max disruption X* (default 0.30; 1.0 for Scenario 4), limited to the
       scenario's own targets and the allowlisted operation types; **or**
     - *Activation only*: the workflow will pause for a separate containment authorization.
4. Enter your name as **Approver**, tick the acknowledgement and click **Authorize and start**.

### 13.2 Watch it run

The **workflow timeline** under the header shows the current stage, progress and status on every page. Click
**Stages** to see all 19 stages. Navigate freely: all seven pages follow the same workflow and run, and nothing needs
to be started again. Refreshing the page, closing the tab or restarting the backend during a wait does not lose the
workflow.

| Stage | Typical live duration |
|---|---|
| Validate → restore → verify baseline | 30 s – 2 min (IAM propagation, retried live probes) |
| Activate scenario + controlled activity | 30 s – 2 min |
| **Wait for evidence** | 1 – 15 min. EventBridge → SQS is usually fast; global IAM events come from S3 logs, 5–15 min. Times out after `LIVE_EVIDENCE_TIMEOUT_SECONDS`. |
| Detect → analyze → simulate → select | seconds |
| Execute containment + verify outcome | 1 – 4 min (verification waits up to ~4 min for IAM changes to settle) |
| Report | seconds |

### 13.3 When it pauses

| Pause | What to do |
|---|---|
| **Waiting for evidence** | Nothing; wait. The page shows matched vs expected activity requests. Only events carrying this run's own recorded request IDs count. |
| **Review & authorize** (containment) | Read the strategy, planned changes, predicted disruption and the reason for the pause. Set the maximum authorized disruption, enter your name, acknowledge, then **Authorize containment**. The workflow re-validates first (VALIDATING_CONTAINMENT_AUTHORIZATION). If the lab drifted or new evidence arrived, it recalculates and asks again. |
| **Review & authorize** (activation) | Appears only if you started without the run dialog (API) or the preview expired. Review baseline restoration and setup, then authorize. |

### 13.4 Finish

When the timeline reaches **Report ready**, the outcome is one of:

| Outcome | Meaning |
|---|---|
| `CONTAINED` | Security PASS and services PASS |
| `CONTAINED_WITH_DISRUPTION` | Security PASS, a legitimate service measured down (expected for Scenario 4) |
| `PARTIALLY_CONTAINED` / `CONTAINMENT_FAILED` | Containment incomplete; recovery required |
| `VERIFICATION_UNKNOWN` | Live probes inconclusive. Never reported as success. |
| `NO_ELIGIBLE_STRATEGY`, `BLOCKED`, `TIMED_OUT`, `CANCELLED`, `FAILED`, `INTERRUPTED` | Reported honestly, with a report |

What to check on each page:

| Page | Check |
|---|---|
| Overview | Lab running scenario N; monitoring health |
| Cloud Twin | Baseline → attack → predicted → actual graphs for the run |
| Threat Intelligence | Real CloudTrail events (data source `live`), rules fired, MITRE techniques |
| Attack Analysis | Attack paths from the affected identity to critical assets |
| Containment Simulator | Strategies with R, D and S scores; the selected (lowest S, eligible, complete) strategy |
| Remediation | Containment stages, executed strategy, verification (security vs availability separately), Rollback / Lab Reset |
| Reports | The workflow's immutable report; JSON and HTML downloads with the same revision and digest |

---

## 14. The four scenarios: what to expect

Run them one at a time, with a Lab Reset in between ([section 15](#15-between-scenarios-lab-reset)). A suggested order
is 1, 2, 3, 4.

| # | Scenario | Affected identity | Expected containment | Expected outcome |
|---|---|---|---|---|
| 1 | Excessive S3 access | `lab-reports-user` | Restore the approved user policy | `CONTAINED`, 0% disruption |
| 2 | Risky role assumption | `lab-reports-user` → `lab-analytics-role` session | Combined: contain the caller and revoke older sessions | `CONTAINED`. After reset the unexpired role session stays contained: health **Baseline · sessions contained** (up to 1 h). |
| 3 | Unauthorized Lambda permission | `lab-reports-user` via the Document Service | Restore the approved policy | `CONTAINED`, two critical assets made unreachable |
| 4 | Abnormal data collection | `lab-document-user` (abuse of a legitimate path) | Targeted deny on the document user | `CONTAINED_WITH_DISRUPTION`: Document Service down (weight 80%), Reporting Service PASS |

For Scenario 4:

- If you pre-authorized max disruption **1.0** (the default for this scenario), containment proceeds automatically.
- With a lower envelope (for example 0.25) it pauses at **Review & authorize**. This is the right place to demonstrate
  the authorization gate: raise the limit to at least 0.80 to proceed.

---

## 15. Between scenarios: Lab Reset

A new run already restores the baseline and archives the previous run automatically. Use Lab Reset to finish a session
cleanly, or whenever the lab health isn't **Baseline verified**.

**From the UI:** sidebar **Reset lab…** (or **Lab Reset…** in the red recovery banner) → review the exact operations →
Approver → acknowledge → **Reset lab**.

**From the command line** (uses the same backend, ownership and authorization path):

```powershell
backend\.venv\Scripts\python.exe scripts\reset_lab.py --api http://127.0.0.1:8000
```

It shows the planned operations, then asks for your approver name and for `RESET` to be typed as confirmation. In
Live AWS mode it also needs the operator secret: it prompts for it, or reads `AEGIS_OPERATOR_SECRET` from the
environment. Add `--coordinate-workflow` if a workflow is waiting and you want the reset to cancel it first.

What a reset does (11 persisted stages):

- **Restore:** removes scenario and containment policies, restores the approved baseline, re-enables the designated
  keys.
- **Verify:** rediscovers the lab and verifies configuration, known-session containment and the legitimate services.
- **Archive:** archives the active run (its report stays frozen) and invalidates outstanding authorizations.

| Result | Meaning |
|---|---|
| `RESET_VERIFIED` | Baseline confirmed |
| `RESTORED_UNVERIFIED` | Changes applied, but live verification couldn't confirm the baseline. Health shows **Baseline unverified**; run *Reverify baseline* (read-only) or reset again. |
| `RESET_INCOMPLETE` / `RESET_FAILED` | Recovery required; see [section 16](#16-recovery-rollback-and-cancellation) |

A reset during **Waiting for evidence** or **Waiting for authorization** cancels that workflow first. Its run, evidence
and report are preserved. A reset is refused while an AWS change is actually executing (`409`); retry a moment later.

---

## 16. Recovery, rollback and cancellation

| Situation | Action |
|---|---|
| Red **Recovery required** banner | Read the reason. If it mentions **unknown operation outcomes**, inspect the lab, then run **Lab Reset** (Reverify cannot clear uncertain operations). Otherwise **Reverify baseline** (read-only) may clear it. New scenarios are blocked until it is resolved. |
| **Baseline unverified** | Click **Reverify baseline**. If it still fails, run a Lab Reset. |
| Cancel a running or waiting workflow | **Cancel** in the timeline. Before activation nothing was changed. After activation the run is preserved; use Lab Reset to restore the baseline. |
| Undo a containment but keep the run | Remediation → **Roll back containment…**. Restores the pre-containment snapshot. This may re-introduce the scenario's vulnerable configuration, and is distinct from Reset. |
| Backend crashed or was stopped mid-run | Restart it. Wait stages resume with the same workflow and run. Workflows interrupted during an AWS change become `INTERRUPTED`, the lab shows **Recovery required**, and nothing is retried. Run a Lab Reset after checking the lab. |
| Looking at an older run | Reports → **Executions** → **Open in workspace** (read-only). Use **Return to Active Run** in the blue banner to go back. |

---

## 17. Reports and evidence

- **Reports** opens the active or latest workflow's report automatically. **Executions** lists every workflow per
  scenario, including blocked or cancelled ones that never created a run (`no scenario run`).
- **JSON** and **HTML** exports come from the same immutable revision (`revision_id`, SHA-256 `content_digest`).
  CloudTrail events that arrive after a run was archived are added as dated supplements; the frozen report is never
  rewritten.
- If report generation fails, the security outcome is still recorded. Use **Retry report**.
- Snapshots of pre-change configuration are written to `snapshots\`. Report files and the evaluation CSV go to
  `reports\`.

---

## 18. Shut down and return to a safe state

1. Let any running workflow finish, or cancel it.
2. Run a final **Lab Reset** and confirm **Baseline verified** (or **Baseline · sessions contained**).
3. Stop the frontend and backend (`Ctrl+C` in each terminal).
4. Put the guard back so nothing can change AWS by accident:
   ```dotenv
   AEGIS_DRY_RUN=true
   ```
   or switch to `AEGIS_MODE=fixture` for offline work.
5. Optional: sign out before closing the browser.
6. To remove the lab entirely, run `terraform destroy` in `terraform/` yourself, after reviewing its plan. AegisTwin
   never runs it.

---

## 19. Troubleshooting

| Symptom / code | Cause | Fix |
|---|---|---|
| Backend exits: `AWS mode configuration incomplete: ...` | Missing `.env` values | Run `configure_aws.py`; set `AEGIS_ALLOWED_ACCOUNT_ID`, `OPERATOR_USER_NAME`, `SQS_QUEUE_URL` |
| `operator_auth_unavailable` | `AEGIS_OPERATOR_SECRET` not set | [Section 9](#9-configure-env-for-live-aws); restart the backend |
| `operator_session_required` / `operator_session_invalid` | Not signed in, or the session expired or was revoked | Sign in again |
| `csrf_validation_failed` / `origin_denied` | Page opened on a URL other than `FRONTEND_URL`, or a stale tab | Open exactly `FRONTEND_URL` and reload |
| `dry_run_blocked` | `AEGIS_DRY_RUN=true` | Set it to `false` and restart, only when you intend to make live changes |
| Workflow `BLOCKED (authorization_guardrails_unknown)` | Organizations ancestry unreadable | [Section 8](#8-make-organizations-guardrails-readable) |
| `BLOCKED (operator_identity_invalid)` | Wrong profile, wrong account or expired credentials | `aws sts get-caller-identity --profile aegistwin-operator` |
| `BLOCKED (preconditions_failed)` | Test profile missing, wrong user or key not designated | Check `AEGIS_*_TEST_PROFILE` and `*_ACCESS_KEY_ID` |
| `recovery_required` / `baseline_unverified` | Earlier failure or unverified reset | [Section 16](#16-recovery-rollback-and-cancellation) |
| `workflow_in_progress` | Another workflow, reset or rollback owns the lab (maybe in another tab) | Wait, cancel it, or use a coordinated reset |
| `mutation_in_progress` | An AWS change is executing right now | Retry in a moment |
| `TIMED_OUT (evidence_timeout)` | CloudTrail events didn't arrive in time | Check monitoring health (trail logging, rule targets, SQS backlog, S3 log regions); raise `LIVE_EVIDENCE_TIMEOUT_SECONDS`; reset and re-run |
| Monitoring checks `UNKNOWN (AccessDenied)` | [Section 7](#7-grant-the-operators-missing-read-permissions) not applied | Apply the read-only permissions |
| `idempotency_conflict` | The same request key was reused with different parameters | Start again from the UI (a new key is generated) |
| Live probes `UNKNOWN` / verification slow | IAM propagation (up to ~90 s) or network | Wait; verification retries with backoff and reports UNKNOWN rather than PASS |
| Port 8000 in use | Another process | Change `BACKEND_PORT` and set `$env:AEGIS_BACKEND` for Vite ([section 11](#11-start-aegistwin)) |

Logs: the backend prints JSON log lines to its terminal. For one workflow, `GET /api/workflows/<workflow_id>` shows
every stage with its status, timing and error.

---

## 20. Recording a genuine Live AWS validation

Mocked tests (`test_phase7_mocked_aws_e2e.py`, Playwright `aws-mock`) are **not** Live AWS validation. After a real
session:

1. For each scenario, record in `docs/LIVE_AWS_VALIDATION.md`:
   - the date;
   - workflow ID and run ID;
   - outcome, security and availability status;
   - predicted vs actual disruption;
   - the reset outcome.
2. Attach or link the exported HTML/JSON reports (same `content_digest`).
3. Record anything that failed, timed out or needed recovery. Do not omit or reword failures.
4. Update the preflight matrix (section *13 December 2026* in that file) with the new results.
