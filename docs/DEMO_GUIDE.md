# AegisTwin GCP demo

For a repeatable offline demonstration, use **Fixture mode**. Fixture data and simulated IAM behavior are synthetic; they are not live GCP evidence. Live GCP setup and validation are separate and currently unverified; consult [migration status](GCP_MIGRATION_STATUS.md) and the [GCP runbook](GCP_RUNBOOK.md). The [AWS-era demo](archive/aws/DEMO_GUIDE.md) is retained for historical reference.

## Start the Fixture demo

1. Configure `AEGIS_MODE=fixture` with the [Fixture template](../.env.fixture.example). Start the backend and frontend using the commands in [README](../README.md); open the frontend address printed by Vite. Fixture mode uses local synthetic resources and requires no GCP credentials.
2. Check lab health. If recovery is required or the baseline is unverified, inspect the recovery information and use the appropriate baseline reverify or Lab Reset before beginning another exercise.
3. Select a scenario and start the shared workflow. Follow its timeline through report generation; navigating pages does not require rerunning the scenario.

## What to show

| View | Demonstration |
| --- | --- |
| Overview | Selected scenario, workflow stage and lab health. |
| Cloud Twin | Baseline, attack, predicted and actual graph views for the selected run. |
| Threat Intelligence and Analysis | GCP audit evidence, detections and reachable resources. |
| Containment Simulator and Remediation | Candidate strategies, predicted disruption, execution and security versus service availability verification. |
| Reports | The run's report and execution history; historical browsing is read-only. |

The four scenarios model excessive Cloud Storage access, service-account impersonation and Firestore access, unauthorized Cloud Run invocation, and abnormal use by the legitimate document caller. Scenario 2 demonstrates that removing a Token Creator binding does not invalidate an already-issued credential. Scenario 4 can require disrupting the legitimate Document Service caller; show security and availability outcomes separately. The detailed baseline and ownership rules are in [GCP IAM model](GCP_IAM_MODEL.md).

## Reset and history

Review Lab Reset before authorizing it. Reset restores and checks the approved managed baseline and archives the run when successful; a failure or `RESTORED_UNVERIFIED` result must not be shown as a verified baseline. Temporary protection can remain while a known Scenario 2 credential has not expired. Rollback restores a pre-containment state and is distinct from Lab Reset. Use Reports to open historical executions and return to the active run.

Live GCP mode additionally requires operator sign-in, reviewed authorization, scoped changes and live evidence. Review-only previews do not authorize a mutation. Do not demonstrate real changes until the dedicated project, preflight, reviewed plans and explicit live validation are ready; follow the [runbook](GCP_RUNBOOK.md).
