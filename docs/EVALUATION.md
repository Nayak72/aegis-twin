# Evaluation

## Methodology
`scripts/run_evaluation.py` runs five **labelled cases** end-to-end through the HTTP API, each in an isolated temporary database and fixture lab state:

| Case | Label |
|---|---|
| normal | no incident expected |
| scenario_1 … scenario_4 | one incident with the matching scenario classification expected |

For each scenario case the script: runs the scenario → detection → analysis → simulation → approves the **recommended** strategy → executes → verifies → resets the lab (checking the baseline is restored).

Labels are **case-level** (an incident with the expected `scenario_id` = TP; any incident in the normal case = FP). Event-level labels are not mixed in.

## Metric definitions
- **Precision** = TP/(TP+FP); **Recall** = TP/(TP+FN); **False-positive rate** = FP/(FP+TN).
- **Detection latency** = incident detection time − time of first evidence event. In fixture mode event times are rebased to just before ingestion, so this value is synthetic.
- **Critical before / after** = A0 from analysis; A1 from *fresh re-discovery after execution* (not the prediction).
- **Risk reduction** R = (A0−A1)/A0 of the recommended strategy (predicted).
- **Predicted disruption** = D from simulation; **actual disruption** = D measured from service probes after execution.
- **Prediction agreement** = actual residual critical assets and actual broken services equal the predicted ones.
- **Decision time** = approval − detection (scripted approval in the evaluation; meaningful only for human runs).

## Measured fixture results
Generated 2026-11-30T13:57:47.707699+00:00 (fixture mode).

Detection: TP=4, FP=0, TN=1, FN=0, precision=1.0, recall=1.0, FPR=0.0, average fixture detection latency=61.3 s (synthetic – dominated by the time between the scenario's first replayed event and ingestion).

| case | detection_outcome | severity | mitre | critical_before | critical_after_actual | risk_reduction | recommended_strategy | predicted_disruption | actual_disruption | services_preserved | remediation | verification | prediction_agreement | reset_baseline_verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| normal | TN |  |  | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a | n/a |
| scenario_1 | TP | High (100) | T1078.004 T1530 T1098.003 | 1 | 0 | 100% | Restore approved policy (aegistwin-lab-reports-user) | 0% | 0% | Reporting Service; Document Service | SUCCEEDED | PASS | PASS | True |
| scenario_2 | TP | High (100) | T1078.004 T1098.003 | 1 | 0 | 100% | Combined: contain caller + revoke sessions | 0% | 0% | Reporting Service; Document Service | SUCCEEDED | PASS | PASS | True |
| scenario_3 | TP | High (100) | T1078.004 T1530 T1098.003 | 2 | 0 | 100% | Restore approved policy (aegistwin-lab-reports-user) | 0% | 0% | Reporting Service; Document Service | SUCCEEDED | PASS | PASS | True |
| scenario_4 | TP | High (80) | T1078.004 T1530 | 2 | 0 | 100% | Targeted deny (aegistwin-lab-document-user) | 80% | 80% | Reporting Service | SUCCEEDED | PASS | PASS | True |

Re-run the script to regenerate `reports/evaluation/evaluation_results.{json,csv}`; the Reports page and `/api/metrics/evaluation.csv` read the latest results.

## AWS measurements
**Not yet measured.** Live AWS integration (Phase 9) has not been executed. When it is, record the same columns from live runs here, separately from the fixture table, including real event-delivery delay and IAM propagation retries.

## Interpretation
- All four scenarios are detected and correctly classified; normal activity produced no incident.
- The recommended strategy removed all modelled critical exposure in every scenario, and verification on the remediated state agreed with the prediction.
- Scenario 2 shows why counterfactual simulation matters: single-step responses (restore the caller policy, disable the key, or revoke sessions alone) are *partial*, because an already-issued role session or a new assumption keeps the table reachable; only the combined plan is fully effective.
- Scenario 4 shows that full containment can require real business disruption (Document Service, 80%), and verification reports the outage rather than hiding it.

## Known limitations
Five synthetic cases cannot establish real-world accuracy; the rules were written with knowledge of the scenarios; fixture verification uses the same permission model as the simulator (agreement there demonstrates internal consistency, not ground truth). See [LIMITATIONS.md](LIMITATIONS.md).
