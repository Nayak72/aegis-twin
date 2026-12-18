# AegisTwin (Firebase Spark Edition)

Security digital twin, threat intelligence (`R01`–`R06`), counterfactual containment simulation (`R`, `D`, `S = 0.7(1 − R) + 0.3D`), human-authorized remediation, independent verification, and verifiable lab reset for **Firebase Spark** (free tier, Cloud Billing disabled).

See the [Firebase performance notes](docs/FIREBASE_PERFORMANCE.md) for upgrade instructions, measured timings and offline tests.

## Architecture & Scope

- **Two Execution Modes**:
  - `fixture`: Completely offline simulation with zero network calls or Firebase credentials.
  - `firebase`: Genuine **Firebase Authentication**, **Cloud Firestore Standard edition**, and **Firebase Security Rules** (`firestore.rules`) against `aegistwin-firebase-lab` (Spark free tier, billing disabled).
- **Local Services**: FastAPI backend, React Obsidian UI, SQLite persistence (`aegistwin_fixture_firebase.db` / `aegistwin_live_firebase.db`), Security Digital Twin, Counterfactual Simulator, and the locally hosted Document Service (`/document-service`) connected to genuine Firestore data.
- **Explicit Boundaries**:
  - Never uses Cloud Billing, Blaze upgrade, Cloud Run, Cloud Functions, Cloud Storage, Pub/Sub, Artifact Registry, or Cloud Build.
  - Firebase Security Rules govern client/REST Firestore access and are not equivalent to Google Cloud Infrastructure IAM.
  - The local Document Service is locally hosted inside FastAPI and never presented as a cloud-hosted serverless workload.
  - Evidence comes from actual Firebase cloud responses, local Document Service checks, and trusted backend admin records — never fabricated Google Cloud Audit Logs.
  - Non-administrative Firebase user ID tokens are always used for scenario probes and verification; Admin/ADC credentials are reserved strictly for setup, baseline discovery, approved remediation, and Lab Reset.

## Four Canonical Scenarios

1. `excessive_firestore_access` — Excessive Firestore Permissions (`reports` reads `sensitive_documents`).
2. `risky_privileged_session` — Privilege Escalation & Residual Authenticated-Session Exposure (`reports` elevated claim + retained ID token vs `session_controls`).
3. `unauthorized_document_invocation` — Unauthorized Local Document Service Invocation (`reports` invokes local Document Service exposing `customer_records` / `sensitive_documents`).
4. `abnormal_data_collection` — Abnormal Legitimate Data Collection (`document-caller` burst; 80% Document Service vs 20% Reporting Service weight impact).

## Windows Setup & Startup

### 1. Offline Fixture Mode (zero credentials required)

```powershell
python scripts/setup_local.py
.\start.ps1 -Mode fixture
```

Open **http://localhost:5173** in your browser.

### 2. Live Firebase Spark Mode (`aegistwin-firebase-lab`)

Ensure Google Application Default Credentials (`gcloud auth application-default login`) and project `aegistwin-firebase-lab` are active locally, then provision the approved Spark baseline once:

```powershell
backend\.venv\Scripts\python.exe scripts\setup_firebase.py
.\start.ps1 -Mode firebase
```

When prompted for Operator Sign-In in Live Firebase mode, use your local `AEGIS_OPERATOR_SECRET` stored in `.env.firebase.local`.

## Manual Demonstration Flow

1. Start in **Fixture** (`.\start.ps1 -Mode fixture`) or **Live Firebase** (`.\start.ps1 -Mode firebase`).
2. On **Overview**, verify connection status (`Fixture (offline)` or `Live Firebase Spark · connected`).
3. Select any scenario and click **Run scenario** once.
4. Navigate through all seven pages (**Overview → Cloud Twin → Threat Intelligence → Attack Analysis → Simulator → Remediation → Reports**) to observe the unified active run.
5. Authorize containment if paused, review before/predicted/actual diffs, and open the generated report.
6. Click **Lab Reset…** to restore the approved Spark baseline, verify access controls and service availability, and archive the run cleanly while preserving historical reports.
