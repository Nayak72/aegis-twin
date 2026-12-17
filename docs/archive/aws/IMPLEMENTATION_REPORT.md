# AegisTwin — universal workflow implementation report (13 December 2026)

> Historical AWS-era material: This document describes the retired AWS implementation and may not apply to GCP. See [GCP architecture](ARCHITECTURE.md), [GCP setup](GCP_SETUP.md), and [migration status](GCP_MIGRATION_STATUS.md).

Scope: the approved *Master Architecture Refactoring, Universal Workflow, and Validation Plan* plus the seven final
corrections. This report records what was implemented and what was actually executed. **Mocked AWS results are
integration tests with an injected test adapter and scripted CloudTrail records; they are not Live AWS validation.**
No genuine Live AWS workflow was run (see "Live AWS" below).

## Phase checklist

| Phase | Status | Evidence |
|---|---|---|
| 1 Baseline audit + read-only AWS preflight | Done | baseline: 397 passed / 10 failed before fixes; 4×11 preflight matrix in `LIVE_AWS_VALIDATION.md` |
| 2 Canonical modes, hierarchical model, WAL-safe migration | Done | `test_phase2_db_isolation.py` (incl. new populated-legacy index regression) |
| 3 LabController, ownership, journaling, auth, recovery | Done | `test_phase3_controller_and_auth.py` (incl. revoked-session boundary test) |
| 4 Stage extraction + universal Fixture workflow | Done | `test_phase4_fixture_workflows.py`, `test_scenario_executor.py` (rewritten to canonical contract) |
| 5 Durable reset, reverify, rollback | Done | `test_phase5_reset_and_rollback.py`; rollback now under reservation + mutation lock + intent journal |
| 6 Org evaluation, live authorization, monitoring, incremental evidence | Done (code) / blocked (live) | `test_phase6_*`, `test_phase10_*` (ListRoots tri-state, read-profile validation) |
| 7 Mocked AWS end-to-end | Done | `test_phase7_mocked_aws_e2e.py` (4 scenarios, timeout, drift, partial containment, coordinated reset) |
| 8–9 Authoritative React context, polling, shell, pages | Done | Vitest 50/50; Playwright suites |
| 10 Retire rehearsal + legacy bypasses | Done | rehearsal modules/page/tests deleted; routes 410; step routes 409 by default |
| 11–12 E2E, migration, build, evaluation, Terraform, docs | Done except genuine Live AWS | results below |

## Final corrections (from the approval message)

1. **ListRoots, not ListEnabledPolicyTypes** — `policy_type_status()` reads `ListRoots` `PolicyTypes`: enabled /
   confirmed-disabled (does not block) / unknown (PENDING_* or unreadable → guardrails uncertain).
2. **Reservation + mutation lock** — `LabWorkflowReservationRow` and `LabMutationLockRow` are the only ownership models,
   used by workflows, reset, rollback (newly), recovery and the CLI reset (through the API). No `LabLeaseRow` remains.
3. **`WAITING_FOR_ACTIVATION_AUTHORIZATION → VALIDATING_ACTIVATION_AUTHORIZATION → RESTORING_BASELINE`** — new stage in
   the model, transition graph, executor and UI; stale/expired/missing authorization returns to waiting; the consumed
   activation authorization is revalidated (session, principal, TTL, digest) before `ACTIVATING_SCENARIO`.
4. **Eligibility matrix** — ownership checked before health: an active reservation refuses new scenarios, rollback and
   uncoordinated reset even when the mutation lock is free; a held lock refuses every mutation.
5. **Org read profile** — may be a management or delegated-admin account; accepted only if `DescribeAccount` proves the
   lab account is in its organization and (optional) `AEGIS_EXPECTED_ORG_ID` matches.
6. **Reports by `workflow_id`** — `GET /api/workflows`, `GET /api/workflows/{id}/report`; Reports auto-binds to the
   active/latest workflow; a workflow cancelled/blocked before activation (run_id = null) is reportable.
7. **Consistent contracts** — uppercase canonical stages everywhere, terminal status preserved in frozen reports
   (previously reports recorded `RUNNING`), legacy tests rewritten to the canonical contract.

## Defects found and fixed during validation (with regression tests)

| Defect | Effect | Fix |
|---|---|---|
| Frozen report snapshot recorded `status=RUNNING` | blocked/failed reports looked unfinished | terminal status/outcome passed into report generation |
| Verification window open 30 s past the next run start | Scenario 4 attack (same call shape as the Document probe) classified as `controlled_verification` and never detected — would also affect live AWS | verification windows close at the next scenario run start |
| Late event of an archived run grouped by time with the next run | incident spanning two runs, never attached → evidence timeout | detection groups attributed events by their run |
| Same-second run boundary tie | events of back-to-back runs left unattributed → evidence timeout | recorded request IDs take precedence in attribution |
| Out-of-order partial detection became the permanent primary | role-only detection (wrong classification) blocked Scenario 2 | primary re-selected from the evidence classification before analysis; transient mismatch waitable only while activity evidence is incomplete |
| Reset dialog sent `coordinate_active_workflow=false` during a wait | Lab Reset refused while a workflow waited | the flag comes from the server's reset preview |
| Rebuilding a legacy table collided with its explicit indexes | **backend failed to start** on the populated preview database | drop the renamed table's explicit indexes first (backup is written before) |
| Default pre-authorized envelope too narrow | Scenario 2 containment (analytics role) always paused | envelope = the scenario's own containment scope |
| Rollback without reservation/lock/journal | could race a workflow; no crash record | rollback reservation + mutation lock + intent |
| Workflow row with key but no idempotency record | duplicate workflow on retry | start() returns the keyed workflow |
| Coordinated-reset cancel left stage unfinished | timeline never reached REPORT_READY | report stages finalized for externally terminated workflows |

Test-harness corrections (not product changes): mocked AWS verification used live 2 s backoff; a "decoy" event reused
the run's real session key; a late-delivery record was re-stamped with the current time; Scenario 2's still-valid
session correctly keeps later resets in `BASELINE_WITH_SESSION_PROTECTION`.

## Executed results

All commands run on 13 Dec 2026 on this machine (Windows, Python 3.14 venv, Node 26, system Chrome).

| Suite | Command | Result |
|---|---|---|
| Backend (fixture + mocked AWS) | `backend/.venv/Scripts/python -m pytest backend/tests -q` | **413 passed, 0 failed** |
| Frontend unit | `npm --prefix frontend test` (Vitest) | **50 passed** (9 files) |
| Production build | `npm --prefix frontend run build` | **built** |
| Browser (Playwright, system Chrome) | `npm --prefix frontend run e2e` | **23 passed, 0 failed, 5 skipped** (the 5 Live-AWS-only specs skip in the Fixture project) |
| Evaluation | `python scripts/run_evaluation.py` | 46 labelled detection cases: TP 33, FP 0, TN 13, FN 0; 4/4 containment workflows COMPLETED + RESET_VERIFIED |
| Terraform | `terraform fmt -check -recursive`, `terraform validate` | both pass (no plan/apply) |
| Migration on the real preview database copy | `init_engine` on a copy | 8 → 26 tables, 0 rows lost, WAL-safe backup written |

**Browser acceptance coverage (counted by the suite, `frontend/test-results/e2e-counts-*.json`):**

| Requirement | Fixture | Mocked Live AWS | Total |
|---|---|---|---|
| Scenario × page cells | 28 | 28 | **56** |
| Ordered cross-scenario transitions | 12 | 12 | **24** |
| Same-scenario reruns | 4 | 4 | **8** |
| Post-scenario Lab Resets (RESET_VERIFIED) | 4 | 4 | **8** |
| Persistence across navigation + refresh mid-run | ✓ | ✓ | |
| Simultaneous two-tab start → exactly one workflow; idempotent replay; key conflict 409 | ✓ | ✓ | |
| Historical run view + Return to Active Run | ✓ | ✓ | |
| Legacy step endpoints 409 / rehearsal 410 | ✓ | ✓ | |
| Responsive viewport, skip link, reduced motion | ✓ | ✓ | |
| CSRF / signed-out / anonymous mutation fail closed | n/a | ✓ | |
| Containment outside envelope → pause → authorize → `CONTAINED_WITH_DISRUPTION` (Scenario 4) | n/a | ✓ | |
| Lab Reset during WAITING_FOR_EVIDENCE (cancel, run preserved, report READY) | n/a | ✓ | |
| Lab Reset during WAITING_FOR_AUTHORIZATION | n/a | ✓ | |
| Pre-activation cancel → report with `run_id = null`, status CANCELLED kept | n/a | ✓ | |

**Per-scenario outcomes (Fixture evaluation, universal workflow):** S1 CONTAINED (1→0 critical, D 0%); S2 CONTAINED
(1→0, combined contain + revoke sessions); S3 CONTAINED (2→0); S4 CONTAINED_WITH_DISRUPTION (2→0, predicted and
measured D = 80%, security PASS / availability FAIL). Mocked AWS (`test_phase7_mocked_aws_e2e.py` + browser): S1–S3
CONTAINED, S4 CONTAINED_WITH_DISRUPTION after operator authorization; timeout preserves the run and blocks containment;
drift invalidates authorization and recalculates the simulation; partial containment reports PARTIALLY_CONTAINED with
recovery required.

**Reset verification:** every Fixture and mocked-AWS reset in the suites returned `RESET_VERIFIED`; after Scenario 2 the
lab reports `BASELINE_WITH_SESSION_PROTECTION` while its controlled role session is unexpired.

**Covered by backend tests rather than the browser:** crash/interruption reconciliation (`UNCERTAIN` intents,
`INTERRUPTED` workflows, startup resume of wait stages), `context_revision` persistence across restart, stale
authorization (digest, revision, simulation, expiry, revoked session), populated legacy DB migration and environment
isolation. Cytoscape position stability is covered by graph unit tests only.

## Live AWS

**Not executed (blocked).** Read-only preflight on 13 Dec 2026 against account 533011766672 / ap-southeast-2: operator,
test profiles, lab resources, CloudTrail logging, EventBridge rules, SQS and S3 log delivery PASS; Organizations
SCP/RCP ancestry `AccessDeniedException` (guardrails unavailable → every live workflow BLOCKED by design);
`GetEventSelectors`/`ListTargetsByRule` denied (proposed `iam.tf` permissions not applied); `AEGIS_OPERATOR_SECRET` unset.
No AWS mutation, Terraform apply/destroy or Organizations change was made. Prerequisites: `REMAINING_WORK.md`.

## Changed files (summary)

- Backend core: `services/lab_controller.py`, `scenario_executor.py`, `workflow_models.py`, `auth_service.py`,
  `report_service.py` (new); `scenario_workspace.py`, `incident_service.py`, `lab_reset.py`, `database.py`,
  `adapters/aws_discovery.py`, `aws_remediation.py`, `core/threat_intelligence.py`, `core/permissions.py`, `config.py`,
  `api/scenarios.py`, `api/remediation.py`, `api/auth.py` (new), `main.py`, `models.py`, `schemas.py`.
- Removed: `adapters/rehearsal.py`, `services/rehearsal_{engine,service,workflow}.py`, `pages/RehearsalWorkspace.jsx`
  and rehearsal tests.
- Frontend: `api/client.js`, `hooks/usePolling.js`, `context/AppContext.jsx`, `lib/workflow.js` (new),
  `components/lab/LabControlBar.jsx` and `RunScenarioDialog.jsx` (new), header/sidebar/reset hook, all seven pages.
- Tests: phase 2–10 suites, `e2e_server.py` (test-only), `frontend/e2e/*` (Playwright), rewritten legacy tests.
- Scripts/infra/docs: `run_evaluation.py` (universal workflow), `terraform/iam.tf` (proposed reads), `.env.example`,
  README and `docs/*`.
