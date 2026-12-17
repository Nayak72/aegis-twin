# Evaluation

The evaluation in this repository is an **offline Fixture evaluation** of four GCP-shaped synthetic scenarios. It is not a measurement of detection accuracy, IAM propagation, policy behavior or incident handling in a real GCP environment. The [AWS-era evaluation](archive/aws/EVALUATION.md) is preserved as historical material and must not be presented as GCP evidence.

## Run the local evaluation

From the repository root on Windows:

```powershell
backend\.venv\Scripts\python.exe scripts\run_evaluation.py
```

The script creates isolated temporary Fixture state and databases, runs the four controlled workflows and resets, generates synthetic detection cases and randomized variants, and performs a request-burst sensitivity sweep. It writes results to `reports/evaluation/evaluation_results.json`, `evaluation_results.csv` and `detection_cases.csv`. Review the generated timestamp, `mode`, `provider`, individual results and failures for the specific run; generated local artifacts may reflect a different revision or environment.

Labels are per **case**, not per event. The output reports TP, FP, TN and FN counts and derives precision, recall and false-positive rate where the denominators permit. Processing latency uses the arrival-to-incident timing recorded by the Fixture system; detection latency uses synthetic rebased event timestamps. Predicted versus observed disruption and residual reachability are Fixture-model comparisons, not independent cloud measurements.

## Recorded Fixture observation

The migration status records a local Fixture evaluation of **46 labelled synthetic cases: 33 true positives and 13 true negatives**, with four scenario workflows and resets completed. This is a small, scenario-aware dataset and does not establish real-world rates. Re-run the evaluation after changes and report the generated artifact rather than treating that prior observation as a current benchmark. See [migration status](GCP_MIGRATION_STATUS.md).

## Other verification levels

Frontend unit tests, the backend test suite and Playwright checks are described in [README](../README.md). Playwright's `fixture` project tests offline behavior; `gcp-mock` uses injected adapters and scripted GCP-shaped events. A passing mock does not prove live cloud behavior.

Live validation requires a separate dedicated GCP project, verified identity, scoped authorization, readable guardrails, real audit evidence and independent verification of the actual changes and restoration. No live GCP measurements are claimed here. Record live results, uncertainties, disruptions and reset outcomes separately if that validation is performed; see [GCP preflight](GCP_PREFLIGHT.md) and [the runbook](GCP_RUNBOOK.md).
