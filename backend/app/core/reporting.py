"""GCP incident and workflow report builder (JSON + self-contained HTML)."""
from __future__ import annotations

import html

LIMITATIONS = [
    "Scoped to a single dedicated Google Cloud laboratory project with synthetic academic data.",
    "Application dependencies are explicitly modelled; disruption is weighted by assigned business criticality (80/20).",
    "Threat severity is a weighted heuristic evaluated over Cloud Audit Logs, Cloud Run request logs, and trusted app telemetry.",
    "Cloud Logging Sink -> Pub/Sub delivery can experience latency or out-of-order arrival; deduplication uses canonical LogEntry keys.",
    "Removing IAM impersonation permission does not revoke already-issued short-lived tokens; only unexpired tokens observed or retained in memory are tracked.",
    "Billing budgets and application rate bounds do not constitute hard GCP spend caps.",
]


def build_report(app_name: str, incident: dict, simulation: list[dict], recommendation: dict | None, actions: list[dict], verifications: list[dict]) -> dict:
    draft = incident["evidence"]
    analysis = incident.get("analysis", {})
    attack = analysis.get("attack", {})
    ran = ("SUCCEEDED", "PARTIAL", "FAILED", "DRY_RUN", "ROLLED_BACK")
    executed = next((a for a in reversed(actions) if a["execution_status"] in ran), None)
    approved = executed or (actions[-1] if actions else None)
    selected = None
    if approved:
        selected = next((s for s in simulation if s["id"] == approved["simulation_id"]), None)
    latest_ver = verifications[-1] if verifications else None
    vres = latest_ver["result"] if latest_ver else None
    residual = vres["critical_assets_still_reachable"] if vres else (selected or {}).get("critical_after")
    if vres and vres["security_objective"] == "PASS":
        conclusion = "Modelled critical-asset exposure was removed and independently verified."
    elif vres and vres["security_objective"] == "FAIL":
        conclusion = "Verification FAILED: dangerous access or critical exposure remains."
    elif vres:
        conclusion = "Verification result UNKNOWN: one or more checks could not complete reliably."
    else:
        conclusion = f"Incident is in status {incident['status']}; containment has not been verified."
    if vres and vres.get("actual_disruption"):
        conclusion += f" Measured legitimate-service disruption: {round(vres['actual_disruption'] * 100)}%."
    return {
        "project": app_name,
        "provider": "gcp",
        "report_type": "SIMULATED (Fixture Mode)" if incident["mode"] == "fixture" else "LIVE GCP",
        "incident_id": incident["id"],
        "execution_mode": incident["mode"],
        "detection_timestamp": incident["detected_at"],
        "status": incident["status"],
        "threat_overview": {
            "title": incident["title"],
            "classification": draft.get("classification"),
            "severity": incident["severity"],
            "severity_score": incident["severity_score"],
            "confidence": draft.get("confidence"),
        },
        "affected_identity": incident["affected_identity"],
        "observed_actors": draft.get("observed_actors"),
        "observed_evidence": draft.get("timeline"),
        "threat_indicators": [{"rule": e["rule"], "category": e["category"], "description": e["description"]} for e in draft.get("evidence", [])],
        "mitre_attack": incident.get("mitre"),
        "critical_resource_exposure": {
            "reachable": attack.get("reachable_critical"),
            "unknown": attack.get("unknown_critical"),
            "evidence": attack.get("critical_evidence"),
        },
        "attack_paths": [{"path": p["labels"], "status": p["status"], "evidence": p["evidence"]} for p in attack.get("paths", [])],
        "strategies_compared": [
            {
                "strategy": s["result"]["title"],
                "applicable": s["applicable"],
                "risk_reduction": s["risk_reduction"],
                "disruption": s["result"].get("disruption"),
                "score": s["score"],
                "remaining_critical": s["result"].get("critical_after"),
                "recommended": s["recommended"],
                "note": s["result"].get("inapplicable_reason") or "; ".join(s["result"].get("safety_warnings", [])),
            }
            for s in simulation
        ],
        "recommendation": recommendation,
        "selected_action": ({"strategy": selected["result"]["title"], "planned_changes": selected["result"]["planned_changes"]} if selected else None),
        "human_approval": (
            {
                "approved_by": approved["approved_by"],
                "approved_at": approved["created_at"],
                "environment_revision": approved["environment_revision"],
                "approval_status": approved["approval_status"],
            }
            if approved
            else None
        ),
        "remediation_result": executed["execution_result"] if executed else None,
        "verification": vres,
        "predicted_vs_actual_disruption": (
            {"predicted": latest_ver["predicted_disruption"], "actual": latest_ver["actual_disruption"]} if latest_ver else None
        ),
        "residual_risk": residual,
        "stage_timestamps": analysis.get("stage_times"),
        "limitations": LIMITATIONS,
        "conclusion": conclusion,
    }


def _pct(v) -> str:
    return "n/a" if v is None else f"{round(v * 100)}%"


def _e(v) -> str:
    return html.escape("" if v is None else str(v))


def render_html(report: dict) -> str:
    rows_strat = "".join(
        f"<tr><td>{_e(s['strategy'])}{' <b>(recommended)</b>' if s['recommended'] else ''}</td><td>{_pct(s['risk_reduction'])}</td>"
        f"<td>{_pct(s['disruption'])}</td><td>{_e(s['score'])}</td><td>{_e(', '.join(s['remaining_critical'] or []) if s['remaining_critical'] is not None else 'n/a')}</td>"
        f"<td>{_e(s['note'])}</td></tr>"
        for s in report["strategies_compared"]
    )
    rows_ev = "".join(
        f"<tr><td>{_e(t['time'])}</td><td>{_e(t['service'])}</td><td>{_e(t['event_name'])}</td><td>{_e(t['actor'])}</td>"
        f"<td>{_e(', '.join(t['targets'] or []))}</td><td>{_e(t['outcome'])}</td><td>{_e(t['data_source'])}</td></tr>"
        for t in report["observed_evidence"] or []
    )
    rows_ind = "".join(
        f"<li><b>{_e(i['rule'])}</b> [{_e(i['category'])}] {_e(i['description'])}</li>" for i in report["threat_indicators"]
    )
    rows_mitre = "".join(
        f"<li><a href='{_e(m['url'])}'>{_e(m['id'])}</a> {_e(m['name'])} – {_e(m['basis'])}: {_e(m['justification'])}</li>"
        for m in report["mitre_attack"] or []
    )
    ver = report["verification"] or {}
    rec = report["recommendation"] or {}
    appr = report["human_approval"] or {}
    rem = report["remediation_result"] or {}
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>AegisTwin GCP Report — Incident {report['incident_id']}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:920px;margin:2rem auto;padding:0 1rem;color:#111}}
h1,h2{{margin-top:1.5rem}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #d4d4d8;padding:.45rem;text-align:left;font-size:.9rem}}
th{{background:#f4f4f5}}.badge{{display:inline-block;padding:.2rem .55rem;border-radius:4px;background:#18181b;color:#fff;font-size:.8rem}}</style>
</head><body>
<span class="badge">{_e(report['report_type'])}</span>
<h1>{_e(report['threat_overview']['title'])}</h1>
<p><b>Conclusion:</b> {_e(report['conclusion'])}</p>
<p><b>Affected service account:</b> {_e(report['affected_identity'])} | <b>Severity:</b> {_e(report['threat_overview']['severity'])} ({report['threat_overview']['severity_score']}) | <b>Confidence:</b> {_e(report['threat_overview']['confidence'])}</p>
<h2>1. Threat Evidence &amp; MITRE ATT&amp;CK</h2>
<ul>{rows_ind}</ul><ul>{rows_mitre}</ul>
<table><tr><th>Time</th><th>Service</th><th>Operation</th><th>Principal</th><th>Targets</th><th>Outcome</th><th>Source</th></tr>{rows_ev}</table>
<h2>2. Counterfactual Strategy Simulation</h2>
<table><tr><th>Strategy</th><th>Risk Red. R</th><th>Disruption D</th><th>Cost S</th><th>Remaining Critical</th><th>Notes</th></tr>{rows_strat}</table>
<p><b>Recommendation:</b> {_e(rec.get('explanation'))}</p>
<h2>3. Authorization, Remediation &amp; Verification</h2>
<p><b>Approved by:</b> {_e(appr.get('approved_by'))} | <b>Status:</b> {_e(rem.get('status'))}</p>
<p><b>Security verification:</b> {_e(ver.get('security_objective'))} | <b>Availability:</b> {_e(ver.get('availability_status'))}</p>
<h2>4. Limitations</h2>
<ul>{''.join(f'<li>{_e(x)}</li>' for x in report['limitations'])}</ul>
</body></html>"""
