# Demo Guide

> Historical AWS-era material: This document describes the retired AWS implementation and may not apply to GCP. See [GCP architecture](ARCHITECTURE.md), [GCP setup](GCP_SETUP.md), and [migration status](GCP_MIGRATION_STATUS.md).

## Before the demo
- `python scripts/setup_local.py`, then start the backend and `npm --prefix frontend run dev`; open http://localhost:5173.
- Optional: `python scripts/run_evaluation.py` so the Reports page shows evaluation results.
- Each mode has its own database (`backend/aegistwin_fixture.db`, `backend/aegistwin_aws.db`). A migration backs the
  database up first (`*.bak-<timestamp>`, WAL-safe).

## Choose a mode (`.env`)
- `AEGIS_MODE=fixture` — offline, deterministic, no AWS. Safest for a time-boxed demo.
- `AEGIS_MODE=aws` — the real lab in ap-southeast-2. Requires `AEGIS_OPERATOR_SECRET` (operator sign-in), readable
  Organizations guardrails (see `AWS_SETUP.md`) and `AEGIS_DRY_RUN=false`. With `AEGIS_DRY_RUN=true` every live
  mutation is refused (a fail-closed guard, not a preview mode).

## Before the audience arrives
1. Header: mode indicator, lab health (**Baseline verified**), monitoring; in Live AWS, **Sign in** as the operator.
2. If the header shows **Recovery required** or **Baseline unverified**, use the red banner: *Reverify baseline*
   (read-only) or *Lab Reset…*. New scenarios stay blocked until it is resolved.

## One action per scenario
Pick a scenario (header selector or Overview) and press **Run scenario**. Fixture starts immediately. Live AWS opens a
preview: exact baseline restoration and scenario setup, blockers, Scenario 4 disruption disclosure, and the containment
envelope you pre-authorize (max disruption, allowed targets). The global timeline under the header then shows every
real backend stage and progress. Move freely between the seven pages: they all follow the same workflow and run. Nothing
needs to be run again.

The workflow pauses only for:
- **Waiting for evidence** (Live AWS): real CloudTrail delivery; the run and its evidence survive refresh, tab close and
  a backend restart.
- **Review & authorize** (Live AWS): the selected containment is outside the authorized envelope (e.g. Scenario 4's
  80% Document Service disruption with a 0.25 envelope). Authorizing returns to *Revalidate containment* before any
  change.

| Page | What to show |
|---|---|
| Overview | Lab running scenario N; health checks |
| Cloud Twin | Baseline → attack → predicted → actual/reset graph for the run (stable layout across polls) |
| Threat Intelligence | Evidence timeline, rules R01–R06, MITRE mapping |
| Attack Analysis | Attack paths and blast radius from the attack snapshot |
| Containment Simulator | Strategies with R, D, S; the recommendation the workflow selected |
| Remediation | Containment stages, executed strategy, verification (security vs availability), Rollback / Lab Reset |
| Reports | The workflow's immutable report revision (JSON/HTML with the same digest); executions list per scenario |

## Scenario notes
- **Scenario 1** – direct S3 exposure; restoring the approved policy contains it with 0% disruption.
- **Scenario 2** – a role session was already issued: only the combined plan (contain caller + revoke sessions)
  fully contains; after Lab Reset the unexpired session stays contained (*Baseline · sessions contained*).
- **Scenario 3** – Lambda-mediated path to two critical assets.
- **Scenario 4** – legitimate path abused: containment disrupts the Document Service; the outcome is reported as
  *Contained with disruption* (security PASS, availability FAIL), never as plain success.

## Recovery and history
- **Lab Reset** (sidebar or recovery banner) restores and verifies the baseline and archives the active run. During an
  evidence or authorization wait it cancels that workflow first (run and report preserved).
- **Rollback** (Remediation) restores the pre-containment snapshot of the run; it is distinct from Reset.
- **Reports → Executions → Open in workspace** opens a historical run read-only; **Return to Active Run** goes back.

## Common errors
| Code | Meaning |
|---|---|
| `workflow_in_progress` | Another workflow/reset/rollback owns the lab (also across tabs) |
| `recovery_required` / `baseline_unverified` | Resolve with Reverify baseline or Lab Reset first |
| `operator_session_required` | Sign in (Live AWS) |
| `dry_run_blocked` | `AEGIS_DRY_RUN=true` in Live AWS mode |
| `authorization_guardrails_unknown` | Organizations SCP/RCP hierarchy unreadable: Live AWS execution is blocked |
