# Faster Firebase execution

## Updating a configured lab

1. Finish or cancel the current workflow, resolve any pending recovery and stop the backend. A restart clears retained session tokens in memory.
2. Back up your project. Extract this ZIP separately. In an existing installation, copy the updated source files listed below into the matching locations, including the new parallel.py module. Keep your local .env.firebase.local, SQLite database, data/runtime directory, snapshots and reports together. This preserves the quota ledger and recovery history.
3. Restart using the normal command in PowerShell from the project root. The standard Firebase launcher enables live changes after operator approval. Add the existing -DryRun switch for a read-only startup check.

```powershell
.\start.ps1 -Mode firebase
```

No dependency changes, schema migration or Firebase redeployment are needed for an already provisioned lab. For a new installation, follow README.md. Never include your private configuration in an archive for sharing.

## Measured workflow time

These are offline measurements of the Firebase code path. A local test double supplied Firebase and Firestore responses with **50 ms added per remote call**. Each scenario ran once per version in a fresh test database, with the default verification settings. The timer started before preview and stopped when the workflow reached its terminal report state. Startup, login, initial baseline reverification and human review time were excluded. The tests ran the local FastAPI Document Service, SQLite telemetry, analysis, simulation, approval checks, containment and reporting.

| Scenario | Original | Updated | Time saved | Mock API calls |
| --- | ---: | ---: | ---: | ---: |
| Excessive Firestore access | 20.17 s | 3.89 s | 80.7% | 242 → 199 |
| Risky privileged session | 24.44 s | 4.97 s | 79.7% | 266 → 223 |
| Unauthorized document invocation | 20.55 s | 4.04 s | 80.4% | 249 → 200 |
| Abnormal data collection | 16.74 s | 4.28 s | 74.5% | 260 → 207 |
| **Total from unrounded times** | **81.91 s** | **17.17 s** | **79.0%** | **1,017 → 829** |

All four produced reports and passed containment checks in both versions. Scenario 4 intentionally disrupts the Document Service. The mock counts HTTP calls across services. Firestore document reads and the local quota ledger use different units. Real times depend on network conditions, Firebase response times, throttling, propagation and approvals. No live project was contacted.

## Runtime files and changes

| File | What changed |
| --- | --- |
| backend/app/core/parallel.py | New bounded pools for five independent discovery reads and three verification checks. Waits for outstanding work before returning errors and preserves the reset quota context. |
| backend/app/adapters/firebase_auth.py | Overlaps project binding, database and billing checks after project validation. Reuses per-thread HTTP connections with separate administrative and user transports. |
| backend/app/adapters/firebase_discovery.py | Reads users, controls, collection listings and policy data concurrently. Fetches each ruleset from the freshly resolved release. |
| backend/app/adapters/firebase_remediation.py | Shares concurrent operator checks within the existing 15-second success window. Uses the previously read Firestore update time for conditional writes and keeps post-write verification. |
| backend/app/adapters/firebase_verification.py | Reuses connections for user-token and loopback requests. Each fresh sign-in still runs, and retained tokens keep their original verification path. |
| backend/app/core/verification.py | Runs independent probes concurrently in stable result order. The delay before confirming an expected result is capped at 250 ms. Unexpected results, throttling and network failures retain exponential backoff. |
| backend/app/services/lab_reset.py | Runs baseline service checks concurrently during startup, activation, reverification and reset. |
| backend/app/services/scenario_executor.py | Avoids extra refreshes while waiting for approval and repeated reconciliation before the first evidence poll. Rediscovery still runs after approval. |
| backend/app/services/scenario_service.py | Uses the completed drift check's fresh discovery instead of immediately repeating it. |
| backend/app/services/scenario_workspace.py | Checks for an existing attack snapshot before starting another discovery. |
| lab/document_service/main.py | Fetches entitlement, session control and service policy documents in one batch. Missing, incomplete or mismatched responses stop authorization with HTTP 503. Customer and protected document reads still run under the runtime user's token. |

## Repeat the checks offline

The two new test modules use synthetic data. Install pytest in the existing backend environment if needed. From the project root in PowerShell, run the focused suite and then the four timing cases.

```powershell
$python = ".\backend\.venv\Scripts\python.exe"
& $python -m pip install pytest
& $python -m pytest -q backend/tests/test_firebase_performance.py backend/tests/test_firebase_workflows.py backend/tests/test_live_evidence_wait.py backend/tests/test_runtime_lock.py
$env:AEGIS_TEST_LATENCY_MS = "50"
& $python -m pytest -q -s backend/tests/test_firebase_workflows.py -k test_offline_firebase_workflow
Remove-Item Env:AEGIS_TEST_LATENCY_MS
```

The focused suite passed 45 tests. Full test collection in the original project failed in 22 legacy modules that import missing GCP dependencies, retired adapters or older schema names. Those suites remain in the archive. For a real run, review the stage durations in the workflow response and distinguish approval waits from processing time.
