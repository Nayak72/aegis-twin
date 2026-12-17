# Evaluation

> Historical AWS-era material: This document describes the retired AWS implementation and may not apply to GCP. See [GCP architecture](ARCHITECTURE.md), [GCP setup](GCP_SETUP.md), and [migration status](GCP_MIGRATION_STATUS.md).

## Methodology
AegisTwin has exactly **four controlled scenarios**. Everything below the containment cases is a perturbation of those four recorded datasets (or the normal-activity baseline) used to test detection robustness — not additional scenarios.

`scripts/run_evaluation.py` runs everything end-to-end through the HTTP API; every case uses an isolated temporary database and fixture lab state. Labels are **case-level** (one labelled case = one expected outcome); event-level labels are not mixed in.

1. **Containment cases** – the four controlled scenarios, each run as **one universal Fixture workflow**
   (`POST /api/scenarios/{id}/execute`): baseline restoration and verification → activation → detection → analysis →
   simulation → selection of the lowest-score eligible complete strategy → revalidated authorization → execution →
   verification → immutable report, then an 11-stage Lab Reset (baseline re-checked).
2. **Detection robustness cases** (plus seeded randomized variants of every scenario and of normal activity) – normal activity, out-of-order delivery (role-session events before their `AssumeRole`), duplicate delivery, scenario events interleaved with normal traffic, an expected operation from an unseen network, an expected operation from IOC-listed infrastructure, a burst exactly at the normal limit, and an expected operation that was denied once.
3. **R06 sensitivity sweep** – 2…12 Document Service invocations within 45 s (normal limit 5 per 60 s).

## Metric definitions
- **TP/FP/TN/FN** per labelled case; **precision** = TP/(TP+FP); **recall** = TP/(TP+FN); **FPR** = FP/(FP+TN).
- **Processing latency** (measured) = incident creation − arrival of the last supporting event.
- **Detection latency** (synthetic in fixture mode) = incident creation − first evidence event time (replays rebase timestamps).
- **Critical before/after** = A0 from analysis; A1 from *fresh re-discovery after execution*, not from the prediction.
- **Predicted / actual disruption** = D from simulation vs D measured by service probes after execution.
- **Prediction agreement** = actual residual critical assets and actual broken services equal the predicted ones.
- **Partial alternatives** = applicable executable strategies that would *not* fully contain the incident.

## Latest run (13 Dec 2026, universal workflow)
Detection summary unchanged: 46 labelled cases (34 seeded randomized) – TP=33, FP=0, TN=13, FN=0; precision 1.0, recall
1.0, FPR 0.0; average measured processing latency 103.1 ms; first detecting R06 burst = 6.

| case | workflow | critical before → after | predicted / actual D | verification | prediction | reset |
|---|---|---|---|---|---|---|
| scenario_1 | COMPLETED / CONTAINED | 1 → 0 | 0% / 0% | PASS | PASS | RESET_VERIFIED |
| scenario_2 | COMPLETED / CONTAINED | 1 → 0 | 0% / 0% | PASS | PASS | RESET_VERIFIED |
| scenario_3 | COMPLETED / CONTAINED | 2 → 0 | 0% / 0% | PASS | PASS | RESET_VERIFIED |
| scenario_4 | COMPLETED / CONTAINED_WITH_DISRUPTION | 2 → 0 | 80% / 80% | PASS (availability FAIL) | PASS | RESET_VERIFIED |

Full rows: `reports/evaluation/evaluation_results.{json,csv}`. The earlier table below (1 Dec) predates the universal
workflow and is kept for comparison.

## Measured fixture results (1 Dec 2026, manual step pipeline)
Generated 2026-12-01T10:51:25.333335+00:00 (fixture mode).

**Detection summary:** 46 labelled cases (34 of them seeded randomized variants) – TP=33, FP=0, TN=13, FN=0; precision=1.0, recall=1.0, FPR=0.0; average measured processing latency 14.1 ms.

### Containment cases
| case | detection_outcome | severity | mitre | critical_before | critical_after_actual | risk_reduction | recommended_strategy | partial_alternatives | predicted_disruption | actual_disruption | services_preserved | verification | prediction_agreement | processing_latency_ms | reset_baseline_verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| scenario_1 | TP | High (100) | T1078.004 T1530 T1098.003 | 1 | 0 | 100% | Restore approved policy (aegistwin-lab-reports-user) | 0 | 0% | 0% | Reporting Service; Document Service | PASS | PASS | 10.9 | True |
| scenario_2 | TP | High (100) | T1078.004 T1098.003 | 1 | 0 | 100% | Combined: contain caller + revoke sessions | 4 | 0% | 0% | Reporting Service; Document Service | PASS | PASS | 9.1 | True |
| scenario_3 | TP | High (100) | T1078.004 T1530 T1098.003 | 2 | 0 | 100% | Restore approved policy (aegistwin-lab-reports-user) | 0 | 0% | 0% | Reporting Service; Document Service | PASS | PASS | 10.8 | True |
| scenario_4 | TP | High (80) | T1078.004 T1530 | 2 | 0 | 100% | Targeted deny (aegistwin-lab-document-user) | 0 | 80% | 80% | Reporting Service | PASS | PASS | 27.9 | True |

### Robustness checks of the 4 scenarios (not additional scenarios)
| case | label | outcome | open_incidents | superseded_incidents | severities | description |
|---|---|---|---|---|---|---|
| normal_activity | negative | TN | 0 | 0 |  | Legitimate report reads and Document Service calls |
| out_of_order_delivery | positive | TP | 1 | 1 | High | Scenario 2 with role-session events delivered before AssumeRole |
| duplicate_delivery | positive | TP | 1 | 0 | High | Scenario 3 events delivered twice |
| noise_interleaved | positive | TP | 1 | 0 | High | Scenario 1 interleaved with normal traffic |
| new_source_network | positive | TP | 1 | 0 | Low | Expected operation from an unseen network |
| ioc_source | positive | TP | 1 | 0 | Medium | Expected operation from IOC-listed infrastructure |
| benign_burst_at_limit | negative | TN | 0 | 0 |  | 5 Document Service calls in 40 s (normal limit 5 per 60 s) |
| denied_expected_operation | negative | TN | 0 | 0 |  | Expected report read that was denied once |

### Randomized variants of the 4 scenarios (seed 2026)
Each scenario dataset is perturbed: attacker address drawn from two IOC ranges and two unseen networks, timing rescaled, sensitive object keys changed, delivery order shuffled, and normal traffic mixed in for about half of the variants. Negative variants keep normal activity inside the office network with up to three extra legitimate Document Service calls spaced within the normal rate.

| Dataset | Variants | Detected | Attacker networks used | Time scale range |
|---|---|---|---|---|
| scenario_1 | 6 | 6 | 100.64.12.x, 198.51.100.x, 203.0.113.x | 0.6–1.14 |
| scenario_2 | 6 | 6 | 100.64.12.x, 198.51.100.x, 203.0.113.x | 0.6–1.13 |
| scenario_3 | 6 | 6 | 100.64.12.x, 192.0.2.x, 198.51.100.x | 0.66–1.09 |
| scenario_4 | 6 | 6 | 100.64.12.x, 192.0.2.x, 198.51.100.x, 203.0.113.x | 0.7–1.24 |
| normal (negative) | 10 | false alarms: 0 | 10.20.0.0/16 | 1.04–1.99 |

### R06 sensitivity (Document identity, normal limit 5 / 60 s)
2: — | 3: — | 4: — | 5: — | 6: alert | 7: alert | 8: alert | 9: alert | 10: alert | 11: alert | 12: alert

The first alerting burst is 6 calls, i.e. the rule fires exactly when the normal rate is exceeded; a burst at the limit stays silent.

## AWS measurements (live lab, 2026-12-03)
Account 533011766672, region **ap-southeast-2** (the account's organization SCP allows only this region), multi-region
CloudTrail trail, EventBridge -> SQS for regional events, trail S3 log files for global IAM events, drift check every 60 s.
One controlled run of Scenario 3 (unauthorized Lambda permission) with human approval at every mutating step.

| Measure | Result |
|---|---|
| Scenario setup | `aegistwin-scenario-lambda-invoke` put on `aegistwin-lab-reports-user` (operator profile) |
| Controlled activity | 3 Lambda invocations by the reports test identity: 2 succeeded, 1 AccessDenied during IAM propagation |
| Detection | Incident #4, **High (100)**, rules R01 / R03 / R05, MITRE T1078.004, T1530, T1098.003, confidence High |
| Detection latency | **31 s** from the first malicious API call to the incident |
| Delivery delay (Lambda data events, EventBridge -> SQS) | 3.5 – 11.7 s |
| Policy change evidence | first via the configuration-drift check (actor unknown), later via the trail's S3 logs |
| Critical assets before | 2 (sensitive S3 data, DynamoDB customer records) via the Document Service Lambda |
| Independent oracle (AWS IAM policy simulator) | 100 % agreement on the first-hop permission (after the context fix below) |
| Recommended strategy | Restore approved policy (R = 100 %, predicted D = 0 %); observed-usage check: nothing broken |
| Execution | SUCCEEDED, live (account, allowlist, tag and snapshot checks passed) |
| Verification (real probes with the test identities) | reports-user Invoke **ACCESS_DENIED**; Document Service **PASS**; Reporting Service **PASS**; 1 attempt each |
| Critical assets after (fresh discovery) | 0 |
| Predicted vs actual disruption | 0 % vs 0 % — prediction matched, verification confidence **High** |
| Rollback | SUCCEEDED (warned that it restores the vulnerable policy) |
| Lab reset | SUCCEEDED, baseline verified, drift check clean |
| Lifecycle | detected 12:29:44 -> analyzed 12:34 -> simulated 12:34 -> approved 12:35 -> executed 12:35 -> verified 12:36 (UTC) |

**Issues found by the live run and fixed before recording these results**
- Lambda service `AssumeRole` of its execution role was treated as an unexpected role assumption (false positive) — AWS
  service principals are now labelled `aws_service`.
- The IAM policy simulator was called without request context, so the region-restricting SCP denied everything — the
  oracle now passes `aws:RequestedRegion` and `aws:SecureTransport`.
- Expected source networks were fixture values; they are now configurable per deployment (`AEGIS_EXPECTED_SOURCE_CIDRS`).
  Two Low incidents from setup checks were dispositioned *benign* through the analyst-feedback loop.
- Processing latency used later evidence and could go negative — it now uses the evidence present at creation.
- Late CloudTrail records (via S3, ~6–9 min after the change) of our own authorized setup and rollback opened a spurious
  "Follow-up" incident — late evidence that is entirely authorized-operator activity now joins the existing incident's audit
  trail; when several recorded operations match one change, the most recent one labels it (rollback/reset were mislabelled).
- AegisTwin's own read-only discovery calls dominated stored events (~1,000 within 20 minutes) — operator reads are now
  dropped at ingestion. After the fixes, a full log re-read produced no new incidents.

Follow-up live checks (dry-run, no changes): the guardrail sweep evaluated all 6 lab permissions with AWS's IAM policy
simulator — 100 % agreement, all allowed by the organization; external exposure: no cross-account or public entry points.

One live run is a demonstration, not a statistical evaluation; the other three scenarios have not been run live.

## Interpretation
- All scenarios and robustness variants were detected and classified; no benign case raised an incident.
- Out-of-order delivery initially attributes session activity to the role; when the `AssumeRole` arrives the evidence is re-attributed and the early incident is closed as superseded, leaving one open incident with the session linked.
- Scenario 2 shows why counterfactual simulation matters: single-step responses leave the table reachable through the already-issued session or a new assumption; only the combined plan is fully effective.
- Scenario 4 shows that full containment can require real disruption (Document Service, 80%), and verification reports the outage.

## Known limitations
The cases are small and synthetic, and the rules were written with knowledge of the scenarios; fixture verification uses the same permission model as the simulator (internal consistency, not ground truth). See [LIMITATIONS.md](LIMITATIONS.md).
