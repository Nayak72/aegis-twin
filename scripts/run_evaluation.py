"""Run the fixture evaluation: normal activity + four controlled scenarios, end to end through the API.

Each case runs in an isolated temporary database and lab state. Results are written to
reports/evaluation/evaluation_results.{json,csv}. All values are measured from the runs - nothing is
hardcoded. Labels are CASE-level (one labelled case = one expected incident or none).

Usage:  backend/.venv/Scripts/python scripts/run_evaluation.py   (Windows)
        backend/.venv/bin/python scripts/run_evaluation.py        (macOS/Linux)
"""
from __future__ import annotations

import csv
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402

CASES = [("normal", None), ("scenario_1", "excessive_s3_access"), ("scenario_2", "risky_role_assumption"),
         ("scenario_3", "unauthorized_lambda_permission"), ("scenario_4", "abnormal_data_collection")]


def ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def run_case(dataset: str, scenario_id: str | None) -> dict:
    tmp = Path(tempfile.mkdtemp(prefix="aegis-eval-"))
    settings = Settings(mode="fixture", database_url=f"sqlite:///{(tmp / 'eval.db').as_posix()}", runtime_dir=tmp / "runtime",
                        snapshot_dir=tmp / "snapshots", report_dir=tmp / "reports", fixture_dir=ROOT / "data" / "fixtures")
    row = {"case": dataset, "expected_scenario": scenario_id or "none (normal activity)"}
    with TestClient(create_app(settings)) as c:
        if scenario_id is None:
            r = c.post("/api/events/replay", json={"dataset": "normal"}).json()
        else:
            r = c.post(f"/api/scenarios/{scenario_id}/run").json()
        created = r["incidents_created"]
        row["events_ingested"] = r["stored"]
        row["incidents_created"] = len(created)
        incidents = [c.get(f"/api/incidents/{i}").json() for i in created]
        match = next((i for i in incidents if i["scenario_id"] == scenario_id), None) if scenario_id else None
        if scenario_id is None:
            row["detection_outcome"] = "FP" if created else "TN"
        else:
            row["detection_outcome"] = "TP" if match else "FN"
        inc = match or (incidents[0] if incidents else None)
        row["detected_classification"] = inc["scenario_id"] if inc else ""
        row["severity"] = f"{inc['severity']} ({inc['severity_score']})" if inc else ""
        row["mitre"] = " ".join(m["id"] for m in inc["mitre"]) if inc else ""
        row["detection_latency_s"] = round((ts(inc["detected_at"]) - ts(inc["evidence"]["first_evidence_at"])).total_seconds(), 1) if inc else ""
        if not match:
            for k in ("critical_before", "critical_after_actual", "risk_reduction", "recommended_strategy", "predicted_disruption",
                      "actual_disruption", "services_preserved", "decision_time_s", "remediation", "verification", "prediction_agreement",
                      "reset_baseline_verified"):
                row[k] = "n/a"
            return row
        iid = match["id"]
        a = c.post(f"/api/incidents/{iid}/analyze").json()
        s = c.post(f"/api/incidents/{iid}/simulate").json()
        rec_id = s["recommendation"]["strategy_id"]
        rec = next(x for x in s["strategies"] if x["result"]["strategy_id"] == rec_id)
        ap = c.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec_id, "approved_by": "evaluation-script", "acknowledge": True}).json()
        ex = c.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]}).json()
        v = c.post(f"/api/incidents/{iid}/verify", json={}).json()
        stages = c.get(f"/api/incidents/{iid}").json()["analysis"]["stage_times"]
        res = v["result"]
        row.update({
            "critical_before": len(a["analysis"]["reachable_critical"]),
            "critical_after_actual": len(res["critical_assets_still_reachable"]),
            "risk_reduction": f"{round(rec['risk_reduction'] * 100)}%" if rec["risk_reduction"] is not None else "n/a",
            "recommended_strategy": rec["result"]["title"],
            "predicted_disruption": f"{round(res['predicted_disruption'] * 100)}%",
            "actual_disruption": f"{round(res['actual_disruption'] * 100)}%" if res["actual_disruption"] is not None else "UNKNOWN",
            "services_preserved": "; ".join(sv["name"] for sv in res["services"] if sv["status"] == "PASS") or "none",
            "decision_time_s": round((ts(stages["APPROVED"]) - ts(stages["DETECTED"])).total_seconds(), 2),
            "remediation": ex["status"],
            "verification": v["security_status"],
            "prediction_agreement": res["prediction_matched"],
        })
        p = c.post("/api/lab/reset/preview", json={}).json()
        reset = c.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "evaluation-script",
                                                "acknowledge": True}).json()
        row["reset_baseline_verified"] = reset["baseline_verified"]
    return row


def main() -> None:
    rows = [run_case(d, s) for d, s in CASES]
    tp = sum(r["detection_outcome"] == "TP" for r in rows)
    fp = sum(r["detection_outcome"] == "FP" for r in rows)
    tn = sum(r["detection_outcome"] == "TN" for r in rows)
    fn = sum(r["detection_outcome"] == "FN" for r in rows)
    lat = [r["detection_latency_s"] for r in rows if isinstance(r["detection_latency_s"], (int, float))]
    detection = {
        "true_positives": tp, "false_positives": fp, "true_negatives": tn, "false_negatives": fn,
        "precision": round(tp / (tp + fp), 3) if tp + fp else None,
        "recall": round(tp / (tp + fn), 3) if tp + fn else None,
        "false_positive_rate": round(fp / (fp + tn), 3) if fp + tn else None,
        "avg_detection_latency_s_fixture": round(sum(lat) / len(lat), 1) if lat else None,
    }
    out = {"generated_at": datetime.now(timezone.utc).isoformat(), "mode": "fixture", "label_level": "case",
           "detection": detection, "cases": rows,
           "note": "Fixture measurements on 5 small synthetic, labelled cases (case-level labels). Detection latency uses rebased "
                   "replay timestamps and decision time reflects an automated script approval; neither is an AWS measurement, and "
                   "the results do not imply real-world detection accuracy. AWS measurements are reported separately once run."}
    dest = ROOT / "reports" / "evaluation"
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "evaluation_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    with open(dest / "evaluation_results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    print(json.dumps(detection, indent=2))
    for r in rows:
        print(f"{r['case']:<11} {r['detection_outcome']:<3} before={r['critical_before']} after={r['critical_after_actual']} "
              f"R={r['risk_reduction']} D_pred={r['predicted_disruption']} D_actual={r['actual_disruption']} "
              f"verify={r['verification']} match={r['prediction_agreement']} :: {r['recommended_strategy']}")
    print(f"written to {dest}")


if __name__ == "__main__":
    main()
