# Architecture

## System architecture
```mermaid
flowchart TB
  subgraph AWS["Isolated AWS lab account"]
    IAM[IAM users/roles] --- S3[(S3 buckets)] --- DDB[(DynamoDB)] --- L[Lambda]
    CT[CloudTrail] --> EB[EventBridge default bus] --> Q[SQS queue]
  end
  subgraph Local["Local machine"]
    API[FastAPI backend 127.0.0.1:8000]
    DB[(SQLite)]
    UI[React dashboard :5173]
  end
  Q -- long polling --> API
  IAM -. Boto3 discovery .-> API
  API -- approved remediation --> IAM
  API --- DB
  UI -- /api (polling) --> API
  FX[(data/fixtures + data/events)] -. fixture mode .-> API
```

## AWS lab
Two IAM users (reports, document), two roles (analytics, Lambda execution), two application buckets (sensitive / reports) and a protected CloudTrail bucket, one DynamoDB table, one Lambda (`lab/lambda_function.py`), one trail with scoped data events, two EventBridge rules, one SQS queue, and a restricted operator user. The approved baseline policies are a single source of truth (`data/baseline_permissions.json`) rendered both by Terraform and by the backend.

## Backend modules
| Module | Responsibility |
|---|---|
| `core/permissions.py` | Restricted IAM evaluator (Allow/Deny/Unknown, trust, session-revocation condition) |
| `core/twin.py` | NetworkX MultiDiGraph: nodes, CAN_ASSUME / CAN_READ / CAN_INVOKE / RUNS_AS / EXPOSES_DATA / REQUIRES edges, Cytoscape JSON |
| `core/attack_analysis.py` | BFS over attacker edges only, bounded path enumeration, unknown-state propagation |
| `core/dependencies.py` | Legitimate service requirement evaluation |
| `core/threat_intelligence.py` | Normalisation, redaction, rules R01–R06, correlation, severity, MITRE |
| `core/simulator.py` / `scoring.py` | Strategy generation, deep-copy simulation, R/D/S, ranking & explanation |
| `core/changes.py` | ChangeOp model: apply to copy, snapshot, inverse (rollback), revision hash |
| `core/safety.py` | Account/allowlist/tag/template checks, tokens, expiry |
| `core/verification.py` | Fresh-discovery graph check + controlled probes with bounded retries |
| `core/reporting.py` | JSON + HTML report |
| `adapters/fixture.py` | Fixture discovery, state mutation, permission-engine probes (runs the real Lambda handler) |
| `adapters/aws_*.py` | Boto3 discovery, remediation, live probes, EventBridge envelope parsing, SQS consumer |
| `services/*` | Workflow orchestration (incident lifecycle, scenarios, reset, listener) |
| `api/*` | Thin FastAPI routers |

## Database
`events` (unique `event_id`, indexed time/actor) · `incidents` (evidence/MITRE/analysis JSON, stage timestamps) · `simulations` (one row per strategy, revision) · `actions` (approval token, expiry, revision, planned changes, execution result, snapshot ref) · `verifications` · `operations` (recorded operator context: scenario setup, verification windows, rollback/reset previews and tokens, event-processing failures).

## Event processing
```mermaid
sequenceDiagram
  participant SRC as SQS / fixture replay
  participant N as normalize()
  participant DB as SQLite
  participant TI as detect()
  SRC->>N: CloudTrail record
  N->>N: redact, resolve logical ids, scope filter
  N->>DB: insert unless event_id exists (dedupe)
  DB->>TI: events in [earliest new − merge window, now]
  TI->>TI: session map, rules R01–R06, sliding window, correlation per root identity
  TI->>DB: create / update incidents (no duplicates for already-covered evidence)
```

## Detection pipeline details
- **Scope filter → dedupe → store**: out-of-scope events are dropped, `eventID` is unique, credentials are redacted and access-key IDs hashed for correlation.
- **Detection lock**: API replays and the SQS consumer thread never run correlation concurrently.
- **Idempotent correlation**: drafts already covered by existing incidents are skipped; open incidents are updated; evidence arriving after containment opens exactly one follow-up incident.
- **Out-of-order delivery**: if role-session events arrive before their `AssumeRole`, they are first attributed to the role; when the link arrives, the untouched role incident is closed as superseded.
- **Context enrichment**: per-identity expected networks and the local IOC list (`data/ioc.json`) add evidence and indicators.
- **Feedback**: analyst dispositions are stored on incidents and turned into reviewable suggestions for `data/expected_behavior.json`.
- **Exercises**: every controlled scenario run (and lab reset) starts a new exercise; evidence from different runs is never
  correlated into one incident, and a recorded run's or replay's events are only explained by operations of that run.
- **Re-evaluation**: `POST /api/incidents/reevaluate` re-applies the current rules to stored events — it refreshes the
  classification of open incidents and closes untouched incidents the rules no longer support; it never creates incidents.
- **Measured latency**: processing latency (received → incident) and per-source delivery delay are reported separately from event-time-based detection latency.

## Model checks and data-driven inputs
- **Observed usage** (`core/usage.py`): distinct successful operations from the event history (excluding incident evidence) are re-authorized against each strategy's predicted environment.
- **Oracle** (AWS mode): first-hop permissions of every critical path are re-evaluated with `iam:SimulatePrincipalPolicy`; agreement is stored with the analysis.
- **Monitoring health** (AWS mode): trail logging, EventBridge rule state and SQS backlog at `/api/monitoring/health`.
- **Threshold suggestions**: busiest non-incident window per identity vs the configured R06 limit, at `/api/threat-rules/suggestions`.

## Simulation workflow
1. Load the current environment (fresh discovery) and incident context (affected identity, known sessions, observed access).
2. Build graph, compute A0 and service status.
3. Generate applicable strategies from the incident state.
4. For each: deep copy → apply ops → rebuild → reachability (A1) → dependencies (D) → R, S, warnings.
5. Rank: reject unsafe/inapplicable/unknown, prefer complete containment, ascending S, then fewer modifications / least-privilege restoration.
6. Persist with the environment revision used.

## Remediation workflow
```mermaid
stateDiagram-v2
  [*] --> DETECTED
  DETECTED --> ANALYZED
  ANALYZED --> SIMULATED
  SIMULATED --> APPROVED: human approval (strategy, targets, revision, expiry)
  APPROVED --> EXECUTED: token + account + allowlist + revision + snapshot
  APPROVED --> FAILED: partial/failed execution
  EXECUTED --> VERIFIED: security PASS
  EXECUTED --> PARTIALLY_CONTAINED: security FAIL with partial strategy
  EXECUTED --> FAILED
  VERIFIED --> CLOSED
  EXECUTED --> ROLLED_BACK: approved rollback
  VERIFIED --> ROLLED_BACK
```

## Frontend — Obsidian design system

- Tokens: `frontend/src/design-system/tokens.css` (colours, radii, motion, fonts) mapped to Tailwind utilities in `src/index.css` (`bg-panel`, `text-muted`, `border-line`, `text-bad` …). Components never hard-code colours; Cytoscape reads the same CSS variables at runtime (`components/graph/graphStyles.js`).
- Primitives: `components/ui.jsx` (Button, IconButton, Tooltip, Panel, Tabs, SegmentedControl, StatusDot, LifecycleStatus, MetricStrip, Dialog/ConfirmDialog with focus trap, Skeleton, EmptyState, ErrorState, JsonBlock, CopyButton).
- Shell: `App.jsx` + `components/layout/` (collapsible Sidebar with lab environment and Reset, Header with breadcrumb and the global ScenarioSelector, workspace StatusBar, Ctrl/⌘ K CommandPalette — navigation and read-only scenario selection only).
- Graph: `components/graph/` — one Cytoscape instance per mount, incremental batched updates, deterministic layered layout shared by before/after canvases, toolbar (zoom, fit, reset layout, attack-only, dependencies, blocked, fullscreen), exact-ID path focus, snapshot-bound inspector, synchronised comparison, change summary from the backend graph diff.
- Containment: `components/containment/PolicyDiffViewer.jsx` renders backend `planned_changes` before/after documents as unified or side-by-side diffs.
- Backend addition for the redesign: `GET /api/scenarios` entries carry `summary` (latest run's severity, critical exposure before/after, disruption, verification) so Overview and Reports show evidence-backed figures only.
- Local preview without touching AWS: launch config `backend-fixture` forces fixture mode and a separate SQLite file.
