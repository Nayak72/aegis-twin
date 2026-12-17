"""Universal workflow- and run-scoped report generation with immutable revisions & supplements.

Satisfies:
- Immediate report resolution upon workflow start (even when run_id is null).
- Honest execution summaries across every terminal state (BLOCKED, FAILED, TIMED_OUT, CANCELLED, INTERRUPTED,
  NO_ELIGIBLE_STRATEGY, CONTAINED_WITH_DISRUPTION, CONTAINMENT_FAILED, PARTIALLY_CONTAINED, VERIFICATION_UNKNOWN).
- Generating a report NEVER changes a FAILED/CANCELLED/BLOCKED/TIMED_OUT/INTERRUPTED workflow into COMPLETED/success,
  and NEVER alters already-recorded security_status / availability_status.
- Independent retry on failed report generation; immutable frozen revisions; append-only supplements.
- Exact JSON and HTML parity bound to identical revision_id and content_digest.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from html import escape

from sqlalchemy import select

from ..core.lab_model import utcnow
from ..core.scenario_registry import get_registry
from ..database import session_scope
from ..errors import not_found
from ..models import (
    ReportRevisionRow,
    ReportSupplementRow,
    ScenarioRunRow,
    ScenarioWorkflowRow,
    WorkflowAuthorizationRow,
)

_FAILURE_STATUSES = {"BLOCKED", "FAILED", "TIMED_OUT", "INTERRUPTED", "CANCELLED"}


def _sha256_json(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:32]


def _sanitize_auth_records(db, env_id: str, wf_id: str) -> list[dict]:
    rows = db.scalars(
        select(WorkflowAuthorizationRow)
        .where(WorkflowAuthorizationRow.environment_id == env_id, WorkflowAuthorizationRow.workflow_id == wf_id)
        .order_by(WorkflowAuthorizationRow.created_at)
    ).all()
    return [
        {
            "auth_id": r.id,
            "purpose": r.purpose,
            "operator_name": r.operator_name,
            "approved_by": r.approved_by,
            "auth_method": r.auth_method,
            "cloud_principal": r.cloud_principal or r.aws_principal_arn,
            "status": r.status,
            "project_id": r.project_id or r.account_id,
            "region": r.region,
            "maximum_disruption": r.maximum_disruption,
            "bound_strategy_id": r.bound_strategy_id,
            "digest": (r.bound_operation_digest or r.activation_digest or "")[:16],
            "created_at": r.created_at.isoformat(),
            "consumed_at": r.consumed_at.isoformat() if r.consumed_at else None,
        }
        for r in rows
    ]


def _supplements_for(db, env_id: str, workflow_id: str, run_id: str | None) -> list[dict]:
    q = select(ReportSupplementRow).where(ReportSupplementRow.environment_id == env_id)
    if run_id:
        q = q.where((ReportSupplementRow.workflow_id == workflow_id) | (ReportSupplementRow.run_id == run_id))
    else:
        q = q.where(ReportSupplementRow.workflow_id == workflow_id)
    rows = db.scalars(q.order_by(ReportSupplementRow.id)).all()
    return [
        {
            "id": r.id,
            "kind": r.kind,
            "payload": json.loads(r.payload_json),
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


def create_pending_revision(db, rt, wf: ScenarioWorkflowRow) -> ReportRevisionRow:
    rev_id = f"rep-{secrets.token_hex(8)}"
    row = ReportRevisionRow(
        id=rev_id,
        environment_id=wf.environment_id,
        workflow_id=wf.id,
        run_id=wf.run_id,
        scenario_id=wf.scenario_id,
        revision_no=1,
        report_status="PENDING",
        workflow_status_snapshot=wf.status,
        outcome_snapshot=wf.outcome,
        security_status_snapshot=wf.security_status,
        availability_status_snapshot=wf.availability_status,
        frozen=False,
        content_digest="",
        report_json="{}",
        report_html="",
        created_at=utcnow(),
    )
    db.add(row)
    wf.report_revision_id = rev_id
    wf.report_status = "PENDING"
    db.flush()
    return row


def attach_run_id_to_pending_report(db, wf_id: str, run_id: str) -> None:
    rev = db.scalars(
        select(ReportRevisionRow)
        .where(ReportRevisionRow.workflow_id == wf_id)
        .order_by(ReportRevisionRow.revision_no.desc())
        .limit(1)
    ).first()
    if rev is not None and not rev.frozen:
        rev.run_id = run_id


def append_supplement(
    db,
    *,
    environment_id: str,
    kind: str,
    payload: dict,
    workflow_id: str | None = None,
    run_id: str | None = None,
) -> None:
    rev = None
    if workflow_id:
        rev = db.scalars(
            select(ReportRevisionRow)
            .where(ReportRevisionRow.environment_id == environment_id, ReportRevisionRow.workflow_id == workflow_id)
            .order_by(ReportRevisionRow.revision_no.desc())
            .limit(1)
        ).first()
    elif run_id:
        rev = db.scalars(
            select(ReportRevisionRow)
            .where(ReportRevisionRow.environment_id == environment_id, ReportRevisionRow.run_id == run_id)
            .order_by(ReportRevisionRow.revision_no.desc())
            .limit(1)
        ).first()
    db.add(
        ReportSupplementRow(
            environment_id=environment_id,
            report_revision_id=rev.id if rev else None,
            workflow_id=workflow_id,
            run_id=run_id,
            kind=kind,
            payload_json=json.dumps(payload, default=str),
            created_at=utcnow(),
        )
    )


def _render_workflow_summary_html(rep: dict) -> str:
    wf = rep.get("workflow") or {}
    sc = (rep.get("sections") or {}).get("scenario") or {}
    tl = rep.get("workflow_timeline") or {}
    auths = rep.get("authorizations") or []
    supp = rep.get("supplements") or []
    rows_tl = "".join(
        f"<tr><td><code>{escape(str(stage))}</code></td><td>{escape(str((info or {}).get('status') or 'PENDING'))}</td>"
        f"<td>{escape(str((info or {}).get('duration_ms') or '—'))} ms</td>"
        f"<td>{escape(str((info or {}).get('error') or ''))}</td></tr>"
        for stage, info in tl.items()
    )
    rows_auth = "".join(
        f"<tr><td>{escape(str(a.get('purpose')))}</td><td>{escape(str(a.get('operator_name')))}</td>"
        f"<td>{escape(str(a.get('auth_method')))}</td><td>{escape(str(a.get('status')))}</td></tr>"
        for a in auths
    )
    supp_html = (
        "<section><h2>Supplements (append-only)</h2><ul>"
        + "".join(f"<li><b>{escape(str(s['kind']))}</b> ({escape(str(s['created_at']))}): {escape(json.dumps(s['payload'])[:300])}</li>" for s in supp)
        + "</ul></section>"
        if supp
        else ""
    )
    title = sc.get("title") or rep.get("scenario_id")
    return (
        f"<!doctype html><html><head><meta charset='utf-8'><title>AegisTwin Execution Report {escape(str(rep.get('workflow_id')))}</title>"
        "<style>body{font:13px/1.55 Inter,system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 24px;color:#15161a}"
        "h1{font-size:21px}h2{font-size:15px;margin-top:24px;border-bottom:1px solid #d9dae0;padding-bottom:4px}"
        "table{width:100%;border-collapse:collapse;font-size:12px}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #e6e7eb}</style>"
        f"</head><body><h1>{escape(str(rep.get('report_type', '')))} REPORT — {escape(str(title))}</h1>"
        f"<p>Workflow: <code>{escape(str(rep.get('workflow_id')))}</code> · Run: <code>{escape(str(rep.get('run_id') or 'none (terminated before run creation)'))}</code> · "
        f"Status: <b>{escape(str(wf.get('status')))}</b> · Outcome: <b>{escape(str(wf.get('outcome') or wf.get('status')))}</b> · "
        f"Security: <b>{escape(str(wf.get('security_status') or 'NOT_APPLICABLE'))}</b> · "
        f"Availability: <b>{escape(str(wf.get('availability_status') or 'NOT_APPLICABLE'))}</b> · "
        f"Digest: <code>{escape(str(rep.get('content_digest')))}</code></p>"
        f"<section><h2>Execution Outcome & Recovery</h2><p>{escape(str(rep.get('summary_conclusion') or ''))}</p>"
        f"<p>{escape(str(wf.get('error_message') or ''))}</p></section>"
        f"<section><h2>Workflow Timeline</h2><table><thead><tr><th>Stage</th><th>Status</th><th>Duration</th><th>Note</th></tr></thead><tbody>{rows_tl}</tbody></table></section>"
        + (f"<section><h2>Authorizations (Sanitized Audit)</h2><table><thead><tr><th>Purpose</th><th>Operator</th><th>Method</th><th>Status</th></tr></thead><tbody>{rows_auth}</tbody></table></section>" if auths else "")
        + supp_html
        + "</body></html>"
    )


def generate_workflow_report(
    rt,
    workflow_id: str,
    *,
    force_new_revision: bool = False,
    terminal_status: str | None = None,
    terminal_outcome: str | None = None,
) -> dict:
    """Build and persist an immutable frozen report revision for a workflow (supports run_id=null).

    Does NOT mutate workflow.status, security_status, or availability_status. While the orchestrator is still
    inside GENERATING_REPORT the workflow row is intentionally non-terminal; ``terminal_status`` /
    ``terminal_outcome`` let the frozen snapshot record the terminal values the workflow is about to settle into
    (FAILED/BLOCKED/... never become successful because a report was generated).
    """
    from . import scenario_workspace as ws

    with session_scope() as db:
        wf = db.get(ScenarioWorkflowRow, workflow_id)
        if wf is None:
            raise not_found(f"workflow {workflow_id}")
        env_id = wf.environment_id
        existing_rev = None
        if wf.report_revision_id:
            existing_rev = db.get(ReportRevisionRow, wf.report_revision_id)
        if existing_rev and existing_rev.frozen and existing_rev.report_status == "READY" and not force_new_revision:
            rep = json.loads(existing_rev.report_json)
            rep["supplements"] = _supplements_for(db, env_id, workflow_id, wf.run_id)
            return rep

        sc = get_registry(rt.settings.fixture_dir).get(wf.scenario_id) or {}
        run_row = db.scalars(
            select(ScenarioRunRow).where(ScenarioRunRow.environment_id == env_id, ScenarioRunRow.run_id == wf.run_id)
        ).first() if wf.run_id else None

        stage_states = json.loads(wf.stage_states_json or "{}")
        snap_status = terminal_status or wf.status
        snap_outcome = terminal_outcome or wf.outcome or snap_status
        snap_stage = "REPORT_READY" if terminal_status or wf.stage in ("GENERATING_REPORT", "REPORT_READY") else wf.stage
        auths = _sanitize_auth_records(db, env_id, workflow_id)
        mode_label = "Fixture (modelled offline)" if wf.mode == "fixture" else "Live Firebase Spark"

        if run_row is not None:
            base = ws.build_report(rt, db, run_row)
            sections = base["sections"]
            sections["approval"]["authorizations"] = auths
        else:
            sections = {
                "scenario": {
                    "id": wf.scenario_id,
                    "number": sc.get("number"),
                    "title": sc.get("title"),
                    "description": sc.get("description"),
                    "expected_result": sc.get("expected_result"),
                },
                "run_lifecycle": None,
                "environment_baseline": {"baseline_revision": wf.environment_revision, "graph_snapshots": {}},
                "detection_evidence": None,
                "threat_indicators": [],
                "mitre_attack": [],
                "attack_paths": [],
                "blast_radius": None,
                "simulation": None,
                "recommendation": None,
                "approval": {"authorizations": auths},
                "remediation": None,
                "verification": None,
                "rollback_reset": None,
                "limitations_safety": {
                    "mode": wf.mode,
                    "report_type": mode_label,
                    "limitations": ["Workflow ended prior to full incident containment verification."],
                    "conclusion": wf.error_message or f"Workflow ended with status {snap_status} at stage {snap_stage}.",
                },
            }

        conclusion = (sections.get("limitations_safety") or {}).get("conclusion") or (
            wf.error_message or f"Workflow finished with status {snap_status} ({snap_outcome})."
        )
        rep = {
            "project": rt.settings.app_name,
            "workflow_id": wf.id,
            "run_id": wf.run_id,
            "scenario_id": wf.scenario_id,
            "environment_id": env_id,
            "mode": wf.mode,
            "report_type": mode_label,
            "report_status": "READY",
            "final": True,
            "immutable": True,
            "generated_at": utcnow().isoformat(),
            "workflow": {
                "workflow_id": wf.id,
                "status": snap_status,
                "stage": snap_stage,
                "outcome": snap_outcome,
                "security_status": wf.security_status or "NOT_APPLICABLE",
                "availability_status": wf.availability_status or "NOT_APPLICABLE",
                "simulation_id": wf.simulation_id,
                "recommended_strategy_id": wf.recommended_strategy_id,
                "executed_strategy_id": wf.executed_strategy_id,
                "recovery_required": wf.recovery_required,
                "error_code": wf.error_code,
                "error_message": wf.error_message,
            },
            "workflow_timeline": stage_states,
            "authorizations": auths,
            "summary_conclusion": conclusion,
            "section_order": list(sections.keys()),
            "sections": sections,
        }
        if existing_rev and not existing_rev.frozen:
            rev_row = existing_rev
            rev_no = existing_rev.revision_no
        else:
            rev_no = (existing_rev.revision_no + 1) if existing_rev else 1
            rev_row = ReportRevisionRow(
                id=f"rep-{secrets.token_hex(8)}",
                environment_id=env_id,
                workflow_id=wf.id,
                run_id=wf.run_id,
                scenario_id=wf.scenario_id,
                revision_no=rev_no,
                created_at=utcnow(),
            )
            db.add(rev_row)

        rep["revision_id"] = rev_row.id
        rep["revision_no"] = rev_no
        digest = _sha256_json(rep)
        rep["content_digest"] = digest
        html_str = ws.render_report_html({**rep, "run_id": wf.run_id or wf.id}) if run_row is not None else _render_workflow_summary_html(rep)
        # Embed revision_id into HTML header consistency if needed
        rev_row.run_id = wf.run_id
        rev_row.report_status = "READY"
        rev_row.workflow_status_snapshot = snap_status
        rev_row.outcome_snapshot = snap_outcome
        rev_row.security_status_snapshot = wf.security_status
        rev_row.availability_status_snapshot = wf.availability_status
        rev_row.frozen = True
        rev_row.content_digest = digest
        rev_row.report_json = json.dumps(rep, default=str)
        rev_row.report_html = html_str
        rev_row.error_message = None

        wf.report_status = "READY"
        wf.report_revision_id = rev_row.id
        wf.updated_at = utcnow()
        rep["supplements"] = _supplements_for(db, env_id, workflow_id, wf.run_id)
        return rep


def record_report_failure(workflow_id: str, reason: str) -> None:
    """Persist report generation failure WITHOUT modifying workflow/security/availability outcomes."""
    with session_scope() as db:
        wf = db.get(ScenarioWorkflowRow, workflow_id)
        if wf is None:
            return
        wf.report_status = "FAILED"
        wf.updated_at = utcnow()
        if wf.report_revision_id:
            rev = db.get(ReportRevisionRow, wf.report_revision_id)
            if rev and not rev.frozen:
                rev.report_status = "FAILED"
                rev.error_message = reason[:500]


def get_workflow_report(rt, workflow_id: str) -> tuple[dict, str]:
    """Return `(report_dict, html_str)` for any workflow (including PENDING when run_id is null)."""
    with session_scope() as db:
        wf = db.get(ScenarioWorkflowRow, workflow_id)
        if wf is None or wf.environment_id != rt.settings.environment_id:
            raise not_found(f"workflow {workflow_id}")
        rev = db.get(ReportRevisionRow, wf.report_revision_id) if wf.report_revision_id else None
        supps = _supplements_for(db, wf.environment_id, wf.id, wf.run_id)
        if rev and rev.report_status == "READY" and rev.frozen:
            data = json.loads(rev.report_json)
            data["supplements"] = supps
            return data, rev.report_html
        # Pending or Failed revision: return honest workflow-level state
        pending_payload = {
            "project": rt.settings.app_name,
            "revision_id": rev.id if rev else None,
            "revision_no": rev.revision_no if rev else 1,
            "workflow_id": wf.id,
            "run_id": wf.run_id,
            "scenario_id": wf.scenario_id,
            "environment_id": wf.environment_id,
            "mode": wf.mode,
            "report_type": "Fixture (modelled offline)" if wf.mode == "fixture" else "Live Firebase Spark",
            "report_status": wf.report_status,
            "pending": wf.report_status == "PENDING",
            "final": False,
            "immutable": False,
            "generated_at": utcnow().isoformat(),
            "content_digest": None,
            "workflow": {
                "workflow_id": wf.id,
                "status": wf.status,
                "stage": wf.stage,
                "outcome": wf.outcome,
                "security_status": wf.security_status,
                "availability_status": wf.availability_status,
                "recovery_required": wf.recovery_required,
                "error_code": wf.error_code,
                "error_message": wf.error_message,
            },
            "workflow_timeline": json.loads(wf.stage_states_json or "{}"),
            "authorizations": _sanitize_auth_records(db, wf.environment_id, wf.id),
            "supplements": supps,
            "sections": {},
            "summary_conclusion": rev.error_message if (rev and rev.report_status == "FAILED") else f"Report generation is {wf.report_status} (current stage: {wf.stage}).",
        }
        return pending_payload, _render_workflow_summary_html(pending_payload)


def retry_workflow_report(rt, workflow_id: str) -> dict:
    """Retry report generation safely without altering security/availability outcomes."""
    return generate_workflow_report(rt, workflow_id, force_new_revision=True)
