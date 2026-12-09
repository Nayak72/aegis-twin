"""Controlled scenario definitions, preview, run and prerecorded event replay."""
from __future__ import annotations

import json
import sys
import uuid
from datetime import datetime, timedelta

from ..config import DATA_DIR, REPO_ROOT
from ..core.changes import describe_op, environment_revision
from ..core.lab_model import utcnow
from ..core.safety import SafetyError, approval_expiry, validate_account, validate_ops
from ..core.threat_intelligence import credential_ref
from ..database import session_scope
from ..errors import ServiceError, bad_request, not_found
from ..schemas import ChangeOp, ScenarioRunRequest
from . import incident_service as inc
from .runtime import Runtime

DATASETS = {"normal": "normal_events.json", **{f"scenario_{i}": f"scenario_{i}_events.json" for i in range(1, 5)}}


def _scenario_files(rt: Runtime) -> dict[str, dict]:
    from ..core.scenario_registry import get_registry

    return {s["id"]: s for s in get_registry(rt.settings.fixture_dir).all()}


def list_scenarios(rt: Runtime) -> list[dict]:
    return [{k: v for k, v in s.items() if k != "setup_operations"} | {"setup_operation_count": len(s["setup_operations"])}
            for s in sorted(_scenario_files(rt).values(), key=lambda s: s["number"])]


def _get(rt: Runtime, scenario_id: str) -> dict:
    sc = _scenario_files(rt).get(scenario_id)
    if sc is None:
        raise not_found(f"scenario {scenario_id}")
    return sc


def _ops(rt: Runtime, sc: dict) -> list[ChangeOp]:
    return [ChangeOp(**rt.lab.render(o)) for o in sc["setup_operations"]]


def preview(rt: Runtime, scenario_id: str) -> dict:
    sc = _get(rt, scenario_id)
    env = rt.environment(fresh=True)
    ops = _ops(rt, sc)
    try:
        checks = validate_ops(ops, env, rt.lab, "scenario", (rt.settings.tag_key, rt.settings.tag_value))
    except SafetyError as exc:
        raise ServiceError(403, "safety_rejected", str(exc)) from exc
    token = inc.new_token()
    revision = environment_revision(env)
    with session_scope() as db:
        inc.record_operation(db, "scenario_preview", scenario_id, {
            "token": token, "revision": revision, "expires_at": approval_expiry(rt.settings.approval_ttl_seconds).isoformat()},
            status="PENDING")
    return {"scenario": {k: v for k, v in sc.items() if k != "setup_operations"}, "mode": rt.settings.mode,
            "planned_changes": [describe_op(o, env) for o in ops], "activity": sc["aws_activity"], "safety_checks": checks,
            "operation_token": token, "environment_revision": revision,
            "requires_approval": not rt.settings.is_fixture,
            "dry_run": rt.settings.dry_run and not rt.settings.is_fixture,
            "warning": "Applies a deliberately risky, lab-only configuration to dummy resources." if ops else
                       "No configuration change; runs controlled activity only."}


def render_dataset(rt: Runtime, dataset: str, run_id: str | None = None) -> tuple[list[dict], dict]:
    if dataset not in DATASETS:
        raise not_found(f"dataset {dataset}")
    raw = json.loads((DATA_DIR / "events" / DATASETS[dataset]).read_text(encoding="utf-8"))
    run = run_id or uuid.uuid4().hex[:8]
    now = utcnow()
    max_off = max(r["_offset_seconds"] for r in raw["records"])
    base = now - timedelta(seconds=max_off + 5)
    text = json.dumps(raw["records"]).replace("ASIAFIXTURESESSION01", ("ASIA" + run.upper() + "SESSION")[:20])
    records = rt.lab.render(json.loads(text))
    for rec in records:
        off = rec.pop("_offset_seconds")
        for key in ("eventTime",):
            rec[key] = (base + timedelta(seconds=off)).strftime("%Y-%m-%dT%H:%M:%SZ")
        cred = (rec.get("responseElements") or {}).get("credentials")
        if cred and str(cred.get("expiration", "")).startswith("OFFSET+"):
            cred["expiration"] = (base + timedelta(seconds=int(cred["expiration"][7:]))).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec["eventID"] = f"{rec['eventID']}-r{run}"
        rec["_aegis_exercise"] = f"run-{run}"  # each recorded run is its own exercise (never merged with another run)
    return records, {"run_id": run, "base_time": base.isoformat(), "labels": raw.get("labels", {}), "description": raw.get("description")}


def replay(rt: Runtime, dataset: str) -> dict:
    records, meta = render_dataset(rt, dataset)
    source = "fixture" if rt.settings.is_fixture else "replay"
    result = inc.ingest_records(rt, records, source)
    return {"dataset": dataset, "data_source": source, **meta, **result}


def run(rt: Runtime, scenario_id: str, req: ScenarioRunRequest, run_id: str | None = None, preconsumed: bool = False) -> dict:
    sc = _get(rt, scenario_id)
    ops = _ops(rt, sc)
    tag = (rt.settings.tag_key, rt.settings.tag_value)
    with rt.lock:
        env = rt.environment(fresh=True)
        if not rt.settings.is_fixture and not preconsumed:
            if not (req.operation_token and req.approved_by and req.acknowledge):
                raise bad_request("approval_required", "AWS mode requires a previewed operation token, approved_by and acknowledge")
            with session_scope() as db:
                inc._consume_operation(db, "scenario_preview", scenario_id, req.operation_token, environment_revision(env))
        try:
            if not rt.settings.is_fixture:
                validate_account(rt.adapter)
            validate_ops(ops, env, rt.lab, "scenario", tag)
        except SafetyError as exc:
            raise ServiceError(403, "safety_rejected", str(exc)) from exc

        window_start = utcnow() - timedelta(minutes=10)
        details = {"match": inc.ops_match_entries(ops), "window_start": window_start.isoformat(),
                   "window_end": (utcnow() + timedelta(minutes=30)).isoformat(), "ops": [o.policy_name for o in ops]}
        records, meta = render_dataset(rt, f"scenario_{sc['number']}", run_id) if rt.settings.is_fixture else (None, None)
        if rt.settings.is_fixture:
            # The run starts a new exercise just before its (rebased) first event.
            details["boundary"] = {"id": f"run-{meta['run_id']}",
                                   "at": (datetime.fromisoformat(meta["base_time"]) - timedelta(seconds=1)).isoformat()}
        elif not rt.settings.dry_run:
            details["boundary"] = {"id": f"run-{run_id or uuid.uuid4().hex[:8]}", "at": utcnow().isoformat()}
        with session_scope() as db:
            op = inc.record_operation(db, "scenario_setup", scenario_id, details, approved_by=req.approved_by)
            op.scenario_id, op.run_id = scenario_id, run_id

        if rt.settings.is_fixture:
            results = rt.adapter.apply_changes(ops)
            rt.environment(fresh=True)
            ingest = inc.ingest_records(rt, records, "fixture")
            return {"scenario_id": scenario_id, "mode": "fixture", "setup_results": results, "events": meta, **ingest,
                    "note": "Fixture scenario: simulated lab configuration changed and labelled fixture events replayed."}

        if rt.settings.dry_run:
            return {"scenario_id": scenario_id, "mode": "aws", "status": "DRY_RUN",
                    "setup_results": rt.adapter.apply_changes(ops, dry_run=True), "activity_results": [],
                    "note": "AEGIS_DRY_RUN=true: no AWS configuration was changed and no activity was executed."}

        results = rt.adapter.apply_changes(ops, dry_run=False)
        if any(r["status"] != "applied" for r in results):
            return {"scenario_id": scenario_id, "mode": "aws", "status": "SETUP_FAILED", "setup_results": results}
        if str(REPO_ROOT / "lab") not in sys.path:
            sys.path.insert(0, str(REPO_ROOT / "lab"))
        import scenarios as lab_scenarios  # lab/scenarios.py

        sessions = {"reports": rt.adapter.test_session("lab-reports-user"), "document": rt.adapter.test_session("lab-document-user")}
        role_arns = {"lab-analytics-role": rt.lab.arn("lab-analytics-role")}
        activity = lab_scenarios.run_activity(sc["aws_activity"], {k: v for k, v in sessions.items() if v}, rt.lab.names, role_arns)
        for issued in activity.pop("issued_sessions", []):
            rt.adapter.role_sessions[credential_ref(issued["access_key_id"])] = issued["session"]  # memory only
        rt.environment(fresh=True)
        return {"scenario_id": scenario_id, "mode": "aws", "status": "EXECUTED", "setup_results": results,
                "activity_results": activity["results"],
                "note": "Events arrive through CloudTrail -> EventBridge -> SQS with a delay of minutes; use replay as fallback."}
