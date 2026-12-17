"""Firebase Spark incident and workflow report builder (JSON + self-contained HTML)."""
from __future__ import annotations

import html

LIMITATIONS = [
    "Scoped to a single dedicated Firebase Spark laboratory project with synthetic academic data and billing disabled.",
    "Application dependencies are explicitly modelled; disruption is weighted by assigned business criticality (Document Service 80%, Reporting Service 20%).",
    "Evidence reflects actual Firebase Auth/Firestore cloud request responses, locally hosted Document Service HTTP/auth checks, and trusted backend instrumentation; it is NOT Google Cloud Audit Logs.",
    "Firebase Security Rules are deterministic default-deny application rules for this laboratory ruleset and are not equivalent to Google Cloud Infrastructure IAM.",
    "Removing a custom claim from a Firebase user does not mutate already-minted Firebase ID tokens; session-aware containment uses Firestore session_controls and token revocation timestamps.",
    "If the backend restarts during a retained-session scenario, in-memory retained ID tokens are cleared and verification reports session uncertainty honestly.",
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
        conclusion = "Modelled critical Firestore exposure was removed and independently verified with Firebase user ID tokens."
    elif vres and vres["security_objective"] == "FAIL":
        conclusion = "Verification FAILED: dangerous access or critical Firestore exposure remains."
    elif vres:
        conclusion = "Verification result UNKNOWN: one or more runtime probes could not establish conclusive proof."
    else:
        conclusion = f"Incident is in status {incident['status']}; containment has not been verified."
    if vres and vres.get("actual_disruption"):
        conclusion += f" Measured legitimate-service disruption: {round(vres['actual_disruption'] * 100)}%."
    return {
        "project": app_name,
        "provider": "firebase",
        "report_type": "SIMULATED (Fixture Mode)" if incident["mode"] == "fixture" else "LIVE FIREBASE SPARK",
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
    t = report["threat_overview"]
    crit = report["critical_resource_exposure"]
    ver = report.get("verification") or {}
    strat_rows = "".join(
        f"<tr><td>{_e(s['strategy'])}</td><td>{'Yes' if s['applicable'] else 'No'}</td>"
        f"<td>{_pct(s['risk_reduction'])}</td><td>{_pct(s['disruption'])}</td>"
        f"<td>{'' if s['score'] is None else format(s['score'], '.2f')}</td>"
        f"<td>{'Recommended' if s['recommended'] else ''}</td></tr>"
        for s in report["strategies_compared"]
    )
    path_rows = "".join(f"<li>{_e(' -> '.join(p['path']))} ({_e(p['evidence'])})</li>" for p in report["attack_paths"])
    probe_rows = "".join(
        f"<tr><td>{_e(p['label'])}</td><td>{_e(p['expect'])}</td><td>{_e(p['outcome'])}</td><td>{_e(p['status'])}</td></tr>"
        for p in (ver.get("security_probes", []) + ver.get("service_probes", []))
    )
    limitations = "".join(f"<li>{_e(x)}</li>" for x in report["limitations"])
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>AegisTwin Report #{report['incident_id']}</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111}}
h1,h2{{margin-top:1.5rem}}table{{width:100%;border-collapse:collapse;margin:.75rem 0}}
th,td{{border:1px solid #d1d5db;padding:.45rem .6rem;text-align:left;font-size:.9rem}}
.badge{{display:inline-block;padding:.15rem .5rem;border-radius:4px;background:#e5e7eb;font-size:.8rem}}
</style></head><body>
<h1>AegisTwin Security Incident Report #{report['incident_id']}</h1>
<p><span class="badge">{_e(report['report_type'])}</span> Status: <b>{_e(report['status'])}</b> &middot; Detected: {_e(report['detection_timestamp'])}</p>
<h2>1. Threat Overview</h2>
<p><b>{_e(t['title'])}</b> — Severity: {_e(t['severity'])} ({t['severity_score']}/100), Confidence: {_e(t['confidence'])}%, Identity: <code>{_e(report['affected_identity'])}</code></p>
<h2>2. Critical Firestore Exposure &amp; Attack Paths</h2>
<p>Reachable critical collections: <code>{_e(', '.join(crit.get('reachable') or []) or 'none')}</code></p>
<ul>{path_rows or '<li>No reachable attack paths</li>'}</ul>
<h2>3. Counterfactual Strategies Compared</h2>
<table><thead><tr><th>Strategy</th><th>Applicable</th><th>Risk Reduction</th><th>Disruption</th><th>Score S</th><th>Pick</th></tr></thead><tbody>{strat_rows}</tbody></table>
<h2>4. Remediation &amp; Verification</h2>
<p>{_e(report['conclusion'])}</p>
<table><thead><tr><th>Probe</th><th>Expected</th><th>Actual Outcome</th><th>Result</th></tr></thead><tbody>{probe_rows or '<tr><td colspan="4">Not verified yet</td></tr>'}</tbody></table>
<h2>5. Scope &amp; Limitations</h2><ul>{limitations}</ul>
</body></html>"""
