# Demo Guide

## Before the demo
- `python scripts/setup_local.py`, then start backend and frontend (README).
- Fresh start: stop backend, delete `backend/aegistwin.db` and `data/runtime/fixture_state.json`, restart.
- Optional: `python scripts/run_evaluation.py` so the Reports page shows evaluation results.

## Five-minute demo (Scenario 3)
| Min | Stage | Do | Point out |
|---|---|---|---|
| 0:00 | Normal environment | Overview → Cloud Twin (no incident) | 4 identities, 5 resources, 2 critical assets, both services operational; dependency edges vs permission edges |
| 0:45 | Controlled incident | Threat Intelligence → Scenario 3 **Preview & run** → tick acknowledgement → Run | The exact lab-only policy change; events labelled FIXTURE |
| 1:30 | Threat intelligence | Open incident #1 | Affected identity vs setup actor (operator), rules R01/R03/R05, High severity, MITRE T1078.004 / T1530 / T1098.003 with basis, evidence timeline |
| 2:15 | Attack analysis | **Analyze incident** | Paths: reports user → Document Service Lambda → sensitive S3 and → DynamoDB (2 critical assets) |
| 2:45 | Simulation | **Simulate strategies** | Restore 100%/0%, Disable key 100%/20%, Targeted deny 100%/0%, Stop clients 0%/100%; recommendation text and before/after graphs |
| 3:30 | Approval & execution | Review for approval → Approve (name + acknowledgement) → Execute | Approval bound to revision and expiry; safety checks; snapshot |
| 4:00 | Verification | Verify outcome | Dangerous invoke ACCESS_DENIED, Document & Reporting services PASS, prediction matched, 0% disruption |
| 4:30 | Report & reset | Reports → HTML; Remediation → Lab reset… | SIMULATED banner; baseline restored; Cloud Twin shows the baseline again |

## The other scenarios
- **Scenario 1** – direct S3 exposure; restore policy recommended, disabling the key would break Reporting (20%).
- **Scenario 2** – role session already issued: restoring the user policy or disabling the key leaves the session → *partial*; only the **combined** plan (restore + revoke older sessions) fully contains.
- **Scenario 4** – legitimate path abused: every fully effective option breaks the Document Service (80% disruption); verification reports the real outage.

## Fixture fallback in AWS mode
If live CloudTrail delivery is slow, use **Replay events** on a scenario card – events are clearly labelled `replay`.

## Common errors
| Error | Meaning |
|---|---|
| `stale_simulation` | Lab state changed after the simulation (e.g. another scenario run) – re-analyze/simulate |
| `duplicate_execution` | Action already executed |
| `approval_expired` | Approve again (15-minute window) |
| Verify → `dry_run` | Dry-run made no change; nothing to verify |
