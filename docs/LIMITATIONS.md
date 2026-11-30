# Limitations

- **Same-account modelling only**; cross-account trust, Organizations SCPs, permission boundaries, session policies and most IAM Conditions are not modelled (reported as UNKNOWN or warned).
- **Restricted IAM policy support** – a teaching model of the lab's policy patterns, not the AWS authorization engine. Bucket and Lambda resource policies are discovered but not evaluated for grants.
- **Manually defined dependencies** (`data/dependencies.json`); disruption is a criticality-weighted estimate of two services.
- **Heuristic threat severity** – fixed weights and thresholds, not a probability or a trained model.
- **Small synthetic evaluation dataset** – 5 labelled cases; precision/recall are not indicative of real-world performance.
- **Event delivery delays** – CloudTrail → EventBridge is best-effort and typically minutes; ordering is not guaranteed (the engine re-correlates within a window).
- **Potentially incomplete event visibility** – only configured management/data events are seen; failures to deliver are invisible to AegisTwin.
- **Limited active-session knowledge** – only sessions visible in the evidence are modelled; other issued sessions remain unknown.
- **Estimated vs observed disruption** – fixture verification evaluates the permission engine against the remediated state (and runs the real Lambda code with in-memory data clients); only AWS-mode verification observes real authorization outcomes.
- **Fixture latency figures are synthetic** (replayed timestamps); decision time in the evaluation reflects a scripted approval.
- **Terraform not validated in the build environment** (Terraform CLI unavailable); no provider lock file committed yet.
- **No production readiness** – no authentication on the local API, single-process SQLite, no HA.
- **No guarantee of complete incident recovery** – containing modelled critical access does not prove credentials were recovered or that the account is clean.
