"""Fixture evaluation of AegisTwin (GCP), end to end through the API.

Three parts, all measured from runs (nothing hardcoded):
  1. Containment cases  - the four canonical GCP scenarios, each run as ONE universal Fixture workflow
                          (baseline -> activation -> detection -> analysis -> simulation -> containment
                          -> verification -> report), then a Lab Reset.
  2. Detection cases     - labelled robustness / benign / ambiguous cases (normal activity, out-of-order
                          impersonation delivery, duplicate delivery, noise, new source network, IOC source,
                          benign burst, single denied expected operation), plus seeded randomized variants.
  3. R06 sensitivity     - burst size sweep for document-caller invoking document-service (normal limit 5 per 60 s).

Every case runs in an isolated temporary database and fixture lab state. Labels are CASE-level.
Writes reports/evaluation/evaluation_results.{json,csv}.

Usage:
  backend/.venv/Scripts/python.exe scripts/run_evaluation.py
"""
from __future__ import annotations

import copy
import csv
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "backend"))

from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.services.incident_service import ingest_records  # noqa: E402
from app.services.runtime import get_runtime  # noqa: E402
from app.services.scenario_service import render_dataset  # noqa: E402

SCENARIOS = [
    ("scenario_1", "excessive_storage_access"),
    ("scenario_2", "risky_service_account_impersonation"),
    ("scenario_3", "unauthorized_cloud_run_invocation"),
    ("scenario_4", "abnormal_data_collection"),
]


def ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _method(rec: dict) -> str:
    return (rec.get("protoPayload") or {}).get("methodName") or (rec.get("jsonPayload") or {}).get("event") or ""


def _principal(rec: dict) -> str:
    pp = rec.get("protoPayload") or {}
    return (pp.get("authenticationInfo") or {}).get("principalEmail") or (rec.get("jsonPayload") or {}).get("authenticated_principal") or ""


def _caller_ip(rec: dict) -> str:
    pp = rec.get("protoPayload") or {}
    return ((pp.get("requestMetadata") or {}).get("callerIp")
            or (rec.get("httpRequest") or {}).get("remoteIp") or "")


def fresh_client() -> TestClient:
    tmp = Path(tempfile.mkdtemp(prefix="aegis-eval-"))
    settings = Settings(
        mode="fixture",
        database_url=f"sqlite:///{(tmp / 'eval.db').as_posix()}",
        runtime_dir=tmp / "runtime",
        snapshot_dir=tmp / "snapshots",
        report_dir=tmp / "reports",
        fixture_dir=ROOT / "data" / "fixtures",
    )
    return TestClient(create_app(settings), headers={"X-AegisTwin-Client": "evaluation"})


# ------------------------------------------------------------------ 1. containment cases
def containment_case(dataset: str, scenario_id: str) -> dict:
    row = {"case": dataset, "expected": scenario_id}
    with fresh_client() as c:
        wf = c.post(f"/api/scenarios/{scenario_id}/execute", json={"idempotency_key": f"evaluation-{scenario_id}"}).json()
        w = c.get(f"/api/scenarios/{scenario_id}/workspace").json()
        inc = w.get("incident")
        row["detection_outcome"] = "TP" if inc and w.get("scenario", {}).get("id") == scenario_id else "FN"
        row.update({"workflow_status": wf["status"], "workflow_outcome": wf["outcome"], "report_status": wf["report_status"]})
        if not inc:
            return row
        st = c.get(f"/api/scenarios/{scenario_id}/strategies").json()
        rec_id = (st.get("recommendation") or {}).get("strategy_id")
        rec = next((x for x in st["strategy_results"] if x["strategy_id"] == rec_id), {})
        det = c.get(f"/api/incidents/{inc['id']}").json()
        ver = w.get("verification") or {}
        res = ver.get("result") or {}
        stages = det["analysis"].get("stage_times", {})
        partial = [
            x["title"] for x in st["strategy_results"]
            if x.get("execution_eligibility", {}).get("eligible")
            and not x.get("simulation_only") and not x.get("complete_containment")
        ]
        attack = (w.get("analysis") or {}).get("attack") or {}
        row.update({
            "severity": f"{inc['severity']} ({inc['severity_score']})",
            "mitre": " ".join(m["id"] for m in inc["mitre"]),
            "indicators": " ".join(inc["evidence"]["indicators"]),
            "detection_latency_s_synthetic": round((ts(inc["detected_at"]) - ts(inc["evidence"]["first_evidence_at"])).total_seconds(), 1),
            "processing_latency_ms": round((ts(stages["DETECTED"]) - ts(det["analysis"]["detection_input_received_at"])).total_seconds() * 1000, 1)
            if "DETECTED" in stages and det["analysis"].get("detection_input_received_at") else None,
            "critical_before": len(attack.get("reachable_critical") or []),
            "critical_after_actual": len(res.get("critical_assets_still_reachable") or []),
            "risk_reduction": f"{round((rec.get('risk_reduction') or 0) * 100)}%",
            "recommended_strategy": rec.get("title"),
            "executed_strategy": wf.get("executed_strategy_id"),
            "partial_alternatives": len(partial),
            "predicted_disruption": f"{round(res['predicted_disruption'] * 100)}%" if res.get("predicted_disruption") is not None else "UNKNOWN",
            "actual_disruption": f"{round(res['actual_disruption'] * 100)}%" if res.get("actual_disruption") is not None else "UNKNOWN",
            "services_preserved": "; ".join(sv["name"] for sv in res.get("services", []) if sv["status"] == "PASS") or "none",
            "remediation": (w.get("execution") or {}).get("status"),
            "verification": ver.get("security_status"),
            "availability": ver.get("availability_status"),
            "prediction_agreement": res.get("prediction_matched"),
        })
        p = c.post("/api/lab/reset/preview", json={}).json()
        r = c.post("/api/lab/reset", json={
            "idempotency_key": f"evaluation-reset-{scenario_id}",
            "operation_token": p["operation_token"],
            "approved_by": "evaluation",
            "acknowledge": True,
        }).json()
        row["reset_baseline_verified"] = r.get("baseline_verified")
        row["reset_outcome"] = r.get("outcome")
    return row


# ------------------------------------------------------------------ 2. detection cases
def _template(rt, dataset: str, method_name: str, index: int = 0) -> dict:
    recs, _ = render_dataset(rt, dataset)
    return [r for r in recs if _method(r) == method_name][index]


def _clone(rec: dict, insert_id: str, when: datetime, *, caller_ip: str | None = None, code: int | None = None, status_code: int | None = None) -> dict:
    r = copy.deepcopy(rec)
    r["insertId"] = insert_id
    r["timestamp"] = iso(when)
    if caller_ip is not None:
        if "protoPayload" in r:
            r["protoPayload"].setdefault("requestMetadata", {})["callerIp"] = caller_ip
        if "httpRequest" in r:
            r["httpRequest"]["remoteIp"] = caller_ip
    if code is not None and "protoPayload" in r:
        r["protoPayload"]["status"] = {"code": code, "message": "PERMISSION_DENIED" if code else "OK"}
        for a in r["protoPayload"].get("authorizationInfo") or []:
            if code != 0:
                a["granted"] = False
    if status_code is not None and "httpRequest" in r:
        r["httpRequest"]["status"] = status_code
        if "jsonPayload" in r:
            r["jsonPayload"]["status_code"] = status_code
    return r


def detection_cases() -> list[tuple]:
    now = lambda: datetime.now(timezone.utc)  # noqa: E731

    def normal(rt):
        return [render_dataset(rt, "normal")[0]]

    def out_of_order(rt):
        recs, _ = render_dataset(rt, "scenario_2")
        late = [r for r in recs if "analytics" in _principal(r)]
        return [late, [r for r in recs if r not in late]]

    def duplicate(rt):
        recs, _ = render_dataset(rt, "scenario_3")
        return [recs, copy.deepcopy(recs)]

    def noisy(rt):
        recs, _ = render_dataset(rt, "scenario_1")
        normal_recs, _ = render_dataset(rt, "normal")
        return [sorted(recs + normal_recs, key=lambda r: r["timestamp"])]

    def new_source(rt):
        t = _template(rt, "normal", "storage.objects.get")
        return [[_clone(t, "eval-newsrc-1", now() - timedelta(seconds=5), caller_ip="192.0.2.44")]]

    def ioc_source(rt):
        t = _template(rt, "normal", "storage.objects.get")
        return [[_clone(t, "eval-ioc-1", now() - timedelta(seconds=5), caller_ip="198.51.100.23")]]

    def benign_burst(rt):
        t = _template(rt, "normal", "document_service.process")
        base = now() - timedelta(seconds=40)
        return [[_clone(t, f"eval-bb-{i}", base + timedelta(seconds=6 * i)) for i in range(5)]]

    def denied_expected(rt):
        t = _template(rt, "normal", "storage.objects.get")
        return [[_clone(t, "eval-denied-1", now() - timedelta(seconds=5), code=7)]]

    def reports_incident(incs, **want):
        def ok(i):
            ev = i["evidence"]
            return i["affected_identity"] == "reports" and all(
                (ev.get("scenario_id") == v if k == "scenario_id" else v in ev.get(k, [])) for k, v in want.items()
            )
        return any(ok(i) for i in incs if i["status"] != "CLOSED")

    return [
        ("normal_activity", "negative", "Legitimate GCS report reads and Document Service calls", normal, lambda incs: not incs),
        (
            "out_of_order_delivery", "positive", "Scenario 2 impersonated Firestore access delivered before GenerateAccessToken",
            out_of_order,
            lambda incs: any(i["scenario_id"] == "risky_service_account_impersonation" and i["evidence"]["sessions"] for i in incs if i["status"] != "CLOSED")
            and len([i for i in incs if i["status"] != "CLOSED"]) == 1,
        ),
        (
            "duplicate_delivery", "positive", "Scenario 3 LogEntries delivered twice", duplicate,
            lambda incs: len(incs) == 1 and incs[0]["scenario_id"] == "unauthorized_cloud_run_invocation",
        ),
        (
            "noise_interleaved", "positive", "Scenario 1 interleaved with normal traffic", noisy,
            lambda incs: len(incs) == 1 and incs[0]["scenario_id"] == "excessive_storage_access",
        ),
        ("new_source_network", "positive", "Expected GCS read from an unseen source network", new_source, lambda incs: reports_incident(incs, indicators="unexpected_source")),
        ("ioc_source", "positive", "Expected operation from IOC-listed IP infrastructure", ioc_source, lambda incs: reports_incident(incs, indicators="ioc_match")),
        ("benign_burst_at_limit", "negative", "5 Document Service calls in 40 s (normal limit 5 per 60 s)", benign_burst, lambda incs: not incs),
        ("denied_expected_operation", "negative", "Expected report bucket read denied once", denied_expected, lambda incs: not incs),
    ]


def run_detection_case(name, label, description, builder, check) -> dict:
    with fresh_client() as c:
        rt = get_runtime()
        for batch in builder(rt):
            ingest_records(rt, batch, "fixture")
        incs = [c.get(f"/api/incidents/{i['id']}").json() for i in c.get("/api/incidents").json()]
    passed = bool(check(incs))
    open_incs = [i for i in incs if i["status"] != "CLOSED"]
    outcome = ("TP" if passed else "FN") if label == "positive" else ("TN" if passed else "FP")
    return {
        "case": name,
        "label": label,
        "description": description,
        "outcome": outcome,
        "check_passed": passed,
        "open_incidents": len(open_incs),
        "superseded_incidents": len(incs) - len(open_incs),
        "severities": " ".join(i["severity"] for i in open_incs),
        "classifications": " | ".join(i["evidence"]["classification"] for i in open_incs),
    }


# ------------------------------------------------------------------ 2b. randomized variants
def _rescale(records, scale):
    times = [ts(r["timestamp"]) for r in records]
    end = max(times)
    base = datetime.now(timezone.utc) - timedelta(seconds=5)
    out = []
    for r, t in zip(records, times):
        r = copy.deepcopy(r)
        r["timestamp"] = iso(base - (end - t) * scale)
        out.append(r)
    return out


def randomized_cases(seed: int = 2026, per_scenario: int = 6, negatives: int = 10) -> list[dict]:
    import random

    rng = random.Random(seed)
    attacker_ips = ["203.0.113.{}", "198.51.100.{}", "192.0.2.{}", "100.64.12.{}"]
    rows = []
    for dataset, scenario_id in SCENARIOS:
        for k in range(per_scenario):
            with fresh_client() as c:
                rt = get_runtime()
                recs, _ = render_dataset(rt, dataset)
                ip = rng.choice(attacker_ips).format(rng.randint(2, 250))
                scale = rng.uniform(0.6, 1.25)
                noise, _ = render_dataset(rt, "normal") if rng.random() < 0.5 else ([], None)
                for r in recs:
                    r["insertId"] += f"-v{k}"
                    if _caller_ip(r) == "203.0.113.45":
                        if "protoPayload" in r:
                            r["protoPayload"].setdefault("requestMetadata", {})["callerIp"] = ip
                        if "httpRequest" in r:
                            r["httpRequest"]["remoteIp"] = ip
                batch = _rescale(recs, scale) + noise
                rng.shuffle(batch)
                ingest_records(rt, batch, "fixture")
                incs = [i for i in c.get("/api/incidents").json() if i["status"] != "CLOSED"]
            hit = any(i["scenario_id"] == scenario_id for i in incs)
            rows.append({
                "case": f"{dataset}_v{k}",
                "label": "positive",
                "outcome": "TP" if hit else "FN",
                "source_ip": ip,
                "time_scale": round(scale, 2),
                "noise": bool(noise),
                "open_incidents": len(incs),
            })
    for k in range(negatives):
        with fresh_client() as c:
            rt = get_runtime()
            recs, _ = render_dataset(rt, "normal")
            scale = rng.uniform(0.8, 2.0)
            batch = _rescale(recs, scale)
            for r in batch:
                r["insertId"] += f"-n{k}"
                if _caller_ip(r) == "10.20.0.15":
                    ip = f"10.20.{rng.randint(0, 255)}.{rng.randint(2, 250)}"
                    if "protoPayload" in r:
                        r["protoPayload"].setdefault("requestMetadata", {})["callerIp"] = ip
                    if "httpRequest" in r:
                        r["httpRequest"]["remoteIp"] = ip
            extra = rng.randint(0, 3)
            inv = next(r for r in batch if _method(r) == "document_service.process")
            now = datetime.now(timezone.utc)
            batch += [_clone(inv, f"neg-{k}-{i}", now - timedelta(seconds=30 + 70 * i)) for i in range(extra)]
            rng.shuffle(batch)
            ingest_records(rt, batch, "fixture")
            incs = c.get("/api/incidents").json()
        rows.append({
            "case": f"normal_v{k}",
            "label": "negative",
            "outcome": "FP" if incs else "TN",
            "source_ip": "10.20.0.0/16",
            "time_scale": round(scale, 2),
            "noise": False,
            "open_incidents": len(incs),
        })
    return rows


# ------------------------------------------------------------------ 3. sensitivity
def sensitivity() -> list[dict]:
    rows = []
    for n in range(2, 13):
        with fresh_client() as c:
            rt = get_runtime()
            t = _template(rt, "normal", "document_service.process")
            base = datetime.now(timezone.utc) - timedelta(seconds=50)
            ingest_records(rt, [_clone(t, f"sens-{n}-{i}", base + timedelta(seconds=(45 / max(n - 1, 1)) * i)) for i in range(n)], "fixture")
            incs = c.get("/api/incidents").json()
        rows.append({
            "invocations_in_45s": n,
            "incident": bool(incs),
            "severity": incs[0]["severity"] if incs else "",
            "rules": " ".join(incs[0]["rules"]) if incs else "",
        })
    return rows


def main() -> None:
    containment = [containment_case(d, s) for d, s in SCENARIOS]
    detection = [run_detection_case(*case) for case in detection_cases()]
    sweep = sensitivity()
    randomized = randomized_cases()
    outcomes = [r["detection_outcome"] for r in containment] + [r["outcome"] for r in detection] + [r["outcome"] for r in randomized]
    tp, fp, tn, fn = (outcomes.count(x) for x in ("TP", "FP", "TN", "FN"))
    proc = [r["processing_latency_ms"] for r in containment if r.get("processing_latency_ms") is not None]
    summary = {
        "labelled_cases": len(outcomes),
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": round(tp / (tp + fp), 3) if tp + fp else None,
        "recall": round(tp / (tp + fn), 3) if tp + fn else None,
        "false_positive_rate": round(fp / (fp + tn), 3) if fp + tn else None,
        "avg_processing_latency_ms_measured": round(sum(proc) / len(proc), 1) if proc else None,
        "r06_first_detecting_burst": next((r["invocations_in_45s"] for r in sweep if r["incident"]), None),
        "randomized_variants": len(randomized),
    }
    out = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": "fixture",
        "provider": "gcp",
        "label_level": "case",
        "detection": summary,
        "cases": containment,
        "detection_cases": detection,
        "randomized_cases": randomized,
        "r06_sensitivity": sweep,
        "note": (
            "Fixture measurements on small synthetic, case-labelled GCP Cloud Audit Log & Cloud Run datasets. "
            "Processing latency (received -> incident) is measured; detection latency uses rebased replay timestamps. "
            "Results evaluate offline fixture rules and do not imply Live GCP real-world detection accuracy."
        ),
    }
    dest = ROOT / "reports" / "evaluation"
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "evaluation_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    with open(dest / "evaluation_results.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(containment[0].keys()))
        w.writeheader()
        w.writerows(containment)
    with open(dest / "detection_cases.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(detection[0].keys()))
        w.writeheader()
        w.writerows(detection)
    print(json.dumps(summary, indent=2))
    for r in containment:
        print(
            f"{r['case']:<11} {r['detection_outcome']} before={r.get('critical_before')} after={r.get('critical_after_actual')} "
            f"D_pred={r.get('predicted_disruption')} D_act={r.get('actual_disruption')} verify={r.get('verification')} "
            f"match={r.get('prediction_agreement')} wf={r.get('workflow_status')}/{r.get('workflow_outcome')} reset={r.get('reset_outcome')} :: {r.get('recommended_strategy')}"
        )
    for r in detection:
        print(f"{r['case']:<26} {r['label']:<8} {r['outcome']}  open={r['open_incidents']} superseded={r['superseded_incidents']} {r['severities']}")
    fails = [r["case"] for r in randomized if r["outcome"] in ("FN", "FP")]
    print(f"randomized variants: {len(randomized)} (misses/false alarms: {fails or 'none'})")
    print("R06 sweep:", " ".join(f"{r['invocations_in_45s']}:{'Y' if r['incident'] else '-'}" for r in sweep))
    print(f"written to {dest}")


if __name__ == "__main__":
    main()
