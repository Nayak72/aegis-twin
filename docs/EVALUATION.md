# Evaluation

## Methodology
`scripts/run_evaluation.py` runs everything end-to-end through the HTTP API; every case uses an isolated temporary database and fixture lab state. Labels are **case-level** (one labelled case = one expected outcome); event-level labels are not mixed in.

1. **Containment cases** – the four controlled scenarios: run → detection → analysis → simulation → approval of the *recommended* strategy → execution → verification → lab reset (baseline re-checked).
2. **Detection robustness cases** – normal activity, out-of-order delivery (role-session events before their `AssumeRole`), duplicate delivery, scenario events interleaved with normal traffic, an expected operation from an unseen network, an expected operation from IOC-listed infrastructure, a burst exactly at the normal limit, and an expected operation that was denied once.
3. **R06 sensitivity sweep** – 2…12 Document Service invocations within 45 s (normal limit 5 per 60 s).

## Metric definitions
- **TP/FP/TN/FN** per labelled case; **precision** = TP/(TP+FP); **recall** = TP/(TP+FN); **FPR** = FP/(FP+TN).
- **Processing latency** (measured) = incident creation − arrival of the last supporting event.
- **Detection latency** (synthetic in fixture mode) = incident creation − first evidence event time (replays rebase timestamps).
- **Critical before/after** = A0 from analysis; A1 from *fresh re-discovery after execution*, not from the prediction.
- **Predicted / actual disruption** = D from simulation vs D measured by service probes after execution.
- **Prediction agreement** = actual residual critical assets and actual broken services equal the predicted ones.
- **Partial alternatives** = applicable executable strategies that would *not* fully contain the incident.

## Measured fixture results
Generated 2026-12-01T07:42:08.392301+00:00 (fixture mode).

**Detection summary:** 12 labelled cases – TP=9, FP=0, TN=3, FN=0; precision=1.0, recall=1.0, FPR=0.0; average measured processing latency 14.7 ms.

### Containment cases
| case | detection_outcome | severity | mitre | critical_before | critical_after_actual | risk_reduction | recommended_strategy | partial_alternatives | predicted_disruption | actual_disruption | services_preserved | verification | prediction_agreement | processing_latency_ms | reset_baseline_verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| scenario_1 | TP | High (100) | T1078.004 T1530 T1098.003 | 1 | 0 | 100% | Restore approved policy (aegistwin-lab-reports-user) | 0 | 0% | 0% | Reporting Service; Document Service | PASS | PASS | 10.9 | True |
| scenario_2 | TP | High (100) | T1078.004 T1098.003 | 1 | 0 | 100% | Combined: contain caller + revoke sessions | 4 | 0% | 0% | Reporting Service; Document Service | PASS | PASS | 9.1 | True |
| scenario_3 | TP | High (100) | T1078.004 T1530 T1098.003 | 2 | 0 | 100% | Restore approved policy (aegistwin-lab-reports-user) | 0 | 0% | 0% | Reporting Service; Document Service | PASS | PASS | 10.8 | True |
| scenario_4 | TP | High (80) | T1078.004 T1530 | 2 | 0 | 100% | Targeted deny (aegistwin-lab-document-user) | 0 | 80% | 80% | Reporting Service | PASS | PASS | 27.9 | True |

### Detection robustness cases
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

### R06 sensitivity (Document identity, normal limit 5 / 60 s)
2: — | 3: — | 4: — | 5: — | 6: alert | 7: alert | 8: alert | 9: alert | 10: alert | 11: alert | 12: alert

The first alerting burst is 6 calls, i.e. the rule fires exactly when the normal rate is exceeded; a burst at the limit stays silent.

## AWS measurements
**Not yet measured.** Live AWS integration (Phase 9) has not been executed. When it is, record the same columns here separately, including real delivery delay (`delivery_delay_seconds.live` from `/api/metrics`) and IAM-propagation retry counts.

## Interpretation
- All scenarios and robustness variants were detected and classified; no benign case raised an incident.
- Out-of-order delivery initially attributes session activity to the role; when the `AssumeRole` arrives the evidence is re-attributed and the early incident is closed as superseded, leaving one open incident with the session linked.
- Scenario 2 shows why counterfactual simulation matters: single-step responses leave the table reachable through the already-issued session or a new assumption; only the combined plan is fully effective.
- Scenario 4 shows that full containment can require real disruption (Document Service, 80%), and verification reports the outage.

## Known limitations
The cases are small and synthetic, and the rules were written with knowledge of the scenarios; fixture verification uses the same permission model as the simulator (internal consistency, not ground truth). See [LIMITATIONS.md](LIMITATIONS.md).
