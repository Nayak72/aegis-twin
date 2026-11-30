"""Incident report generation (JSON + self-contained HTML)."""
from __future__ import annotations

import html
import json

LIMITATIONS = [
    "Same-account lab model; restricted IAM policy support (no SCPs, permission boundaries or complex conditions).",
    "Application dependencies are manually defined; disruption is an estimate weighted by assigned criticality.",
    "Threat severity is a heuristic weighted score, not a probability; evaluated on a small synthetic dataset.",
    "CloudTrail/EventBridge delivery is best-effort and delayed; event visibility may be incomplete.",
    "Only role sessions observed in evidence are known; unknown sessions cannot be modelled.",
    "Containment of modelled critical access does not prove credential recovery or full account security.",
]


def build_report(app_name: str, incident: dict, simulation: list[dict], recommendation: dict | None, actions: list[dict],
                 verifications: list[dict]) -> dict:
    draft = incident["evidence"]
    analysis = incident.get("analysis", {})
    attack = analysis.get("attack", {})
    # Latest action that actually ran (rolled-back actions ran too); otherwise the latest approval.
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
        conclusion = "Modelled critical-asset exposure was removed and verified."
    elif vres and vres["security_objective"] == "FAIL":
        conclusion = "Verification FAILED: dangerous access or critical exposure remains."
    elif vres:
        conclusion = "Verification result UNKNOWN: some checks could not be performed reliably."
    else:
        conclusion = f"Incident is in status {incident['status']}; containment has not been verified."
    if vres and vres.get("actual_disruption"):
        conclusion += f" Measured legitimate-service disruption: {round(vres['actual_disruption'] * 100)}%."
    return {
        "project": app_name,
        "report_type": "SIMULATED (fixture mode)" if incident["mode"] == "fixture" else "LIVE AWS",
        "incident_id": incident["id"],
        "execution_mode": incident["mode"],
        "detection_timestamp": incident["detected_at"],
        "status": incident["status"],
        "threat_overview": {"title": incident["title"], "classification": draft.get("classification"),
                            "severity": incident["severity"], "severity_score": incident["severity_score"],
                            "confidence": draft.get("confidence")},
        "affected_identity": incident["affected_identity"],
        "observed_actors": draft.get("observed_actors"),
        "observed_evidence": draft.get("timeline"),
        "threat_indicators": [{"rule": e["rule"], "category": e["category"], "description": e["description"]} for e in draft.get("evidence", [])],
        "mitre_attack": incident.get("mitre"),
        "critical_resource_exposure": {"reachable": attack.get("reachable_critical"), "unknown": attack.get("unknown_critical"),
                                       "evidence": attack.get("critical_evidence")},
        "attack_paths": [{"path": p["labels"], "status": p["status"], "evidence": p["evidence"]} for p in attack.get("paths", [])],
        "strategies_compared": [{"strategy": s["result"]["title"], "applicable": s["applicable"],
                                 "risk_reduction": s["risk_reduction"], "disruption": s["result"].get("disruption"), "score": s["score"],
                                 "remaining_critical": s["result"].get("critical_after"), "recommended": s["recommended"],
                                 "note": s["result"].get("inapplicable_reason") or "; ".join(s["result"].get("safety_warnings", []))}
                                for s in simulation],
        "recommendation": recommendation,
        "selected_action": ({"strategy": selected["result"]["title"], "planned_changes": selected["result"]["planned_changes"]}
                            if selected else None),
        "human_approval": ({"approved_by": approved["approved_by"], "approved_at": approved["created_at"],
                            "environment_revision": approved["environment_revision"], "approval_status": approved["approval_status"]}
                           if approved else None),
        "remediation_result": executed["execution_result"] if executed else None,
        "verification": vres,
        "predicted_vs_actual_disruption": ({"predicted": latest_ver["predicted_disruption"], "actual": latest_ver["actual_disruption"]}
                                           if latest_ver else None),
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
        f"<td>{_e(s['note'])}</td></tr>" for s in report["strategies_compared"])
    rows_ev = "".join(f"<tr><td>{_e(t['time'])}</td><td>{_e(t['service'])}</td><td>{_e(t['event_name'])}</td><td>{_e(t['actor'])}</td>"
                      f"<td>{_e(', '.join(t['targets'] or []))}</td><td>{_e(t['outcome'])}</td><td>{_e(t['data_source'])}</td></tr>"
                      for t in report["observed_evidence"] or [])
    rows_ind = "".join(f"<li><b>{_e(i['rule'])}</b> [{_e(i['category'])}] {_e(i['description'])}</li>" for i in report["threat_indicators"])
    rows_mitre = "".join(f"<li><a href='{_e(m['url'])}'>{_e(m['id'])}</a> {_e(m['name'])} – {_e(m['basis'])}: {_e(m['justification'])}</li>"
                         for m in report["mitre_attack"] or [])
    paths = "".join(f"<li>{_e(' → '.join(p['path']))} <i>({_e(p['evidence'])}, {_e(p['status'])})</i></li>" for p in report["attack_paths"])
    v = report["verification"] or {}
    checks = "".join(f"<tr><td>{_e(c['label'])}</td><td>{_e(c['expect'])}</td><td>{_e(c['outcome'])}</td><td>{_e(c['status'])}</td><td>{_e(c['detail'])}</td></tr>"
                     for c in (v.get("security_checks", []) + v.get("service_checks", [])))
    changes = "".join(f"<li>{_e(c['op'])} on {_e(c['target'])} {_e(c.get('policy_name') or '')}: {_e(c['description'])}</li>"
                      for c in ((report["selected_action"] or {}).get("planned_changes") or []))
    banner = "SIMULATED REPORT – fixture mode, no AWS resources were changed" if report["execution_mode"] == "fixture" else "LIVE AWS LAB REPORT"
    appr = report["human_approval"] or {}
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>AegisTwin incident {report['incident_id']}</title>
<style>body{{font-family:Inter,Segoe UI,Arial,sans-serif;max-width:1000px;margin:24px auto;color:#111;padding:0 16px}}
h1{{font-size:22px}}h2{{font-size:16px;border-bottom:1px solid #ccc;padding-bottom:4px;margin-top:28px}}
table{{border-collapse:collapse;width:100%;font-size:12px}}td,th{{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top}}
th{{background:#f1f5f9}}.banner{{padding:8px 12px;background:{'#fef3c7' if report['execution_mode']=='fixture' else '#dcfce7'};border:1px solid #999;font-weight:600}}
@media print{{a{{color:#000}}}}</style></head><body>
<div class="banner">{_e(banner)}</div>
<h1>{_e(report['project'])} – Incident #{report['incident_id']}: {_e(report['threat_overview']['title'])}</h1>
<p>Mode: {_e(report['execution_mode'])} · Detected: {_e(report['detection_timestamp'])} · Status: {_e(report['status'])} ·
Severity: {_e(report['threat_overview']['severity'])} ({_e(report['threat_overview']['severity_score'])}/100) · Confidence: {_e(report['threat_overview']['confidence'])}</p>
<h2>Threat overview</h2><p>{_e(report['threat_overview']['classification'])}. Affected identity: <b>{_e(report['affected_identity'])}</b>.
Observed actors: {_e(', '.join(report['observed_actors'] or []))}.</p>
<h2>Threat indicators</h2><ul>{rows_ind}</ul>
<h2>MITRE ATT&amp;CK</h2><ul>{rows_mitre or '<li>No technique mapped</li>'}</ul>
<h2>Observed evidence</h2><table><tr><th>Time</th><th>Service</th><th>Event</th><th>Actor</th><th>Targets</th><th>Outcome</th><th>Source</th></tr>{rows_ev}</table>
<h2>Critical resource exposure &amp; attack paths</h2><p>Reachable critical assets: {_e(', '.join((report['critical_resource_exposure'] or {}).get('reachable') or []) or 'none')}</p><ul>{paths}</ul>
<h2>Containment strategies compared</h2><table><tr><th>Strategy</th><th>Risk reduction</th><th>Disruption</th><th>Score</th><th>Remaining critical</th><th>Notes</th></tr>{rows_strat}</table>
<p><b>Recommendation:</b> {_e((report['recommendation'] or {}).get('explanation'))}</p>
<h2>Selected action &amp; approval</h2><p>{_e((report['selected_action'] or {}).get('strategy') or 'None selected')}</p><ul>{changes}</ul>
<p>Approved by: {_e(appr.get('approved_by'))} at {_e(appr.get('approved_at'))} (environment revision {_e(appr.get('environment_revision'))})</p>
<h2>Remediation result</h2><pre>{_e(json.dumps(report['remediation_result'], indent=2) if report['remediation_result'] else 'Not executed')}</pre>
<h2>Post-remediation verification</h2><p>Security objective: <b>{_e(v.get('security_objective'))}</b> · Document Service: {_e(v.get('document_service'))} ·
Reporting Service: {_e(v.get('reporting_service'))} · Prediction matched: {_e(v.get('prediction_matched'))} · Confidence: {_e(v.get('verification_confidence'))}</p>
<table><tr><th>Check</th><th>Expected</th><th>Outcome</th><th>Status</th><th>Detail</th></tr>{checks}</table>
<p>Predicted disruption: {_pct((report['predicted_vs_actual_disruption'] or {}).get('predicted'))} · Actual disruption: {_pct((report['predicted_vs_actual_disruption'] or {}).get('actual'))}</p>
<p>Residual critical exposure: {_e(', '.join(report['residual_risk'] or []) or 'none')}</p>
<h2>Limitations</h2><ul>{''.join(f'<li>{_e(x)}</li>' for x in report['limitations'])}</ul>
<h2>Conclusion</h2><p>{_e(report['conclusion'])}</p></body></html>"""
