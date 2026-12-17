# AegisTwin architecture

AegisTwin models a dedicated Google Cloud laboratory and compares possible containment actions before an operator authorizes a change. `fixture` mode runs offline on synthetic data; `gcp` mode uses Google Cloud APIs and a separately provisioned lab. The historical AWS architecture is retained in [the archive](archive/aws/ARCHITECTURE.md).

```mermaid
flowchart LR
  subgraph Cloud[Dedicated GCP project]
    IAM[Service accounts and IAM] --- GCS[(Cloud Storage)]
    IAM --- FS[(Firestore)]
    RUN[Private Cloud Run document service] --> FS
    RUN --> GCS
    LOG[Cloud Audit Logs and application logs] --> SINK[Logging sink] --> PS[Pub/Sub subscription]
  end
  subgraph Local[AegisTwin controller]
    API[FastAPI and workflow controller] --- DB[(SQLite)]
    UI[React dashboard] --> API
    FX[Fixture model and synthetic events] -. offline mode .-> API
  end
  PS --> API
  API -. discovery and approved IAM changes .-> IAM
  API -. controlled probes .-> GCS
  API -. controlled probes .-> FS
  API -. controlled probes .-> RUN
```

## Workflow and authorization

Both modes use the universal workflow in `backend/app/services/scenario_executor.py` and the stage definitions in `workflow_models.py`. The workflow validates the environment, restores and verifies the baseline, activates the chosen scenario, waits for evidence, analyzes attack paths, simulates strategies, applies an authorized containment action, verifies the outcome and produces a report. Live activation and containment can pause for operator authorization; authorizations are revalidated at the corresponding gate.

The lab controller holds a workflow reservation across waits and a shorter mutation lock while changing the lab. Operation intents record attempted mutations and support recovery after interruption. Reset, rollback and scenario transitions use the same coordination. A reset archives the active run and verifies the resulting baseline; incomplete verification is reported as such.

Application operator sessions are separate from the GCP execution identity. Live operations require authenticated, scoped approval. `AEGIS_DRY_RUN=true` is a mutation guard, not a separate runtime mode. The frontend obtains shared workflow and lab state from `/api/lab/context`; historical reports remain available without activating a previous run.

## GCP model and event evidence

The twin represents service accounts, resource and project IAM policies, role permissions, IAM Deny policies, Principal Access Boundaries and applicable ancestry. Decisions are `ALLOW`, `DENY` or `UNKNOWN`; unreadable guardrails and unsupported conditions preserve uncertainty. Cloud Run invocation and the document service's runtime identity are modeled separately.

The live event adapter consumes Cloud Audit Logs and Cloud Run application logs through a Logging sink and Pub/Sub, with a Cloud Logging API fallback poller. Normalization filters project scope, redacts secrets, assigns event IDs and deduplicates records before detection and attribution. Fixture mode uses synthetic equivalents. The evidence gate requires matching live, attributed evidence before live containment.

Known impersonation credentials are represented by metadata, not persisted bearer tokens. Removing a Token Creator binding does not invalidate an already issued credential; reset and transitions retain temporary service-account protection until known credentials expire or can be verified safely.

## Infrastructure and verification

Terraform defines GCP APIs, service accounts, Cloud Storage, Firestore, Artifact Registry, Cloud Run and monitoring resources. Terraform owns stable infrastructure; AegisTwin owns scenario-controlled IAM relationships. [GCP setup](GCP_SETUP.md) explains the staged deployment and separate state. Offline fixture and mocked-GCP checks do not validate real cloud behavior; see [migration status](GCP_MIGRATION_STATUS.md) for current test and live-validation results.
