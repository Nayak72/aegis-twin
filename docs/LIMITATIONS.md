# Limitations

## Addressed since the first version
| Former limitation | What changed |
|---|---|
| Bucket and Lambda resource policies only warned about | Evaluated with same-account semantics: explicit Deny in any policy wins; access is allowed by an identity-policy Allow **or** a resource-policy grant naming the principal (or `*`). Service principals are ignored for IAM principals; `NotPrincipal` and unknown principals → UNKNOWN. |
| Permission boundaries not modelled | Discovered and enforced: identity-policy allows count only if the boundary also allows. |
| Only one IAM Condition supported | Also `Bool aws:SecureTransport` (lab buckets now deny non-TLS access; AWS SDKs always use TLS). |
| Source IP unused by detection | Per-identity `expected_source_cidrs` (R01 evidence, indicator `unexpected_source`) and a local IOC list (`data/ioc.json`, indicator `ioc_match`, evidence weight 30). |
| Thin "Feedback" stage | Analyst dispositions per incident, analyst-labelled precision, and rule-refinement suggestions (never auto-applied). |
| Unobserved role sessions ignored | Precautionary session-revocation and combined strategies whenever the identity can assume a role, plus explicit warnings on strategies that leave possible sessions alive. |
| Out-of-order delivery left a misattributed incident | Untouched incidents whose evidence is later re-attributed to the session issuer are closed as superseded. |
| Only synthetic latency | Measured processing latency (event received → incident created) and per-source delivery delay. |
| No API protection | State-changing calls need the `X-AegisTwin-Client` header (CSRF guard); optional bearer token `AEGIS_API_TOKEN`. |
| 5-case evaluation | 12 labelled cases (containment + robustness: out-of-order, duplicate, noise, new network, IOC, benign burst, denied expected op) and an R06 sensitivity sweep. |
| Fixture state silently stale after fixture regeneration | Fixture adapter detects a changed baseline, backs up and rebuilds the simulated state. |

## Remaining limitations
- **Same-account model only.** Cross-account trust, Organizations SCPs, session policies, ABAC tags and most other Conditions are not modelled (they are reported as UNKNOWN, never as safe).
- **Resource-policy simplification.** A resource-policy grant naming a principal is treated as not limited by that principal's permission boundary; KMS key policies and S3 ACLs are not modelled. Bucket and Lambda resource policies are not remediation targets (not in the allowlist) – identity-side containment (targeted Deny) still works against them, and the simulator shows identity-only restores as partial.
- **Manually defined dependencies** (`data/dependencies.json`); disruption is a criticality-weighted estimate of two services.
- **Heuristic threat severity** – fixed weights and thresholds, not a probability or a trained model. Analyst feedback produces suggestions; thresholds are not tuned automatically.
- **Small synthetic evaluation** – 12 labelled cases; the rules were written with knowledge of the scenarios. Precision/recall do not indicate real-world performance.
- **Event delivery** – CloudTrail → EventBridge is best-effort and typically minutes; events the trail does not capture are invisible.
- **Session knowledge** – only sessions seen in evidence are modelled as starting points; precautionary revocation covers possible others but cannot prove none exist.
- **Fixture verification is model-based** – fixture probes evaluate the same permission engine against the remediated state (running the real Lambda code with in-memory data clients); agreement shows internal consistency, not ground truth. Only AWS-mode verification observes real authorization.
- **Terraform not validated in the build environment** (Terraform CLI unavailable); no provider lock file committed yet.
- **Live AWS integration not executed** – AWS adapters are tested only with mocked AWS responses.
- **No production readiness** – single-user local API, single-process SQLite, no HA.
- **No guarantee of complete incident recovery** – containing modelled critical access does not prove credentials were recovered or that the account is clean.
