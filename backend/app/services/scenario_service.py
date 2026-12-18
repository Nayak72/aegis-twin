"""Controlled Firebase Spark scenario definitions, preview, activation, and offline fixture replay."""
from __future__ import annotations

from collections import Counter
import contextvars
from datetime import datetime, timedelta
import json
import sys
import uuid

_intent_owner_var: contextvars.ContextVar[tuple[str | None, int]] = contextvars.ContextVar(
    "aegistwin_intent_owner", default=(None, 0)
)


def set_intent_owner(owner_id: str | None, fencing_token: int):
    return _intent_owner_var.set((owner_id, fencing_token))


def reset_intent_owner(tok) -> None:
    _intent_owner_var.reset(tok)


from ..config import DATA_DIR, REPO_ROOT
from ..core.changes import describe_op, environment_revision, results_match_operations
from ..core.lab_model import utcnow
from ..core.safety import SafetyError, approval_expiry, validate_ops, validate_project
from ..database import session_scope
from ..errors import ServiceError, bad_request, conflict, not_found
from ..schemas import ChangeOp, ScenarioRunRequest
from . import incident_service as inc
from .runtime import Runtime

DATASETS = {"normal": "normal_events.json", **{f"scenario_{i}": f"scenario_{i}_events.json" for i in range(1, 5)}}
ACTIVITY_IDENTITIES = {"reports": "reports", "document-caller": "document-caller"}
ACTIVITY_RECOVERY = {
    "NO_TEST_CREDENTIALS": "Retained ID token missing or synthetic user password unset. Run setup_firebase.py and Lab Reset.",
    "USER_DISABLED": "Controlled Firebase user {principal} is disabled; run Lab Reset.",
    "ACCESS_DENIED": "Firebase Security Rules or local Document Service denied the request; reset and verify baseline.",
    "AUTHENTICATION_FAILED": "Firebase ID token authentication failed (401); check WEB_API_KEY and user setup.",
    "CREDENTIAL_EXPIRED": "Temporary Firebase ID token expired; reset and re-run.",
    "NETWORK_ERROR": "Network error calling Firebase / local Document Service endpoint.",
    "THROTTLED": "Spark quota or daily run limit reached; inspect Spark quota banner.",
    "MISSING_RESOURCE": "Synthetic Firestore document missing; run scripts/setup_firebase.py.",
}


def required_principals(sc: dict) -> list[str]:
    acts = sc.get("controlled_activity") if isinstance(sc.get("controlled_activity"), list) else []
    return sorted({ACTIVITY_IDENTITIES[a["identity"]] for a in acts if a.get("identity") in ACTIVITY_IDENTITIES})


def live_preconditions(rt: Runtime, sc: dict) -> list[dict]:
    if rt.settings.is_fixture:
        return []
    checks = []
    try:
        checks.append(validate_project(rt.adapter))
    except SafetyError as exc:
        checks.append({"check": "operator identity", "status": "FAIL", "detail": str(exc)})
    for principal in required_principals(sc):
        has_pw = bool(rt.settings.password_for(principal))
        checks.append(
            {
                "check": f"synthetic identity {principal}",
                "status": "PASS" if has_pw else "FAIL",
                "detail": f"Credentials configured for {rt.lab.identity_email(principal)}" if has_pw else f"Missing password for {principal}",
            }
        )
    return checks


def expected_activity_specs(sc: dict) -> list[dict]:
    activity = sc.get("controlled_activity")
    if not isinstance(activity, list) or not activity:
        raise ValueError("scenario must specify controlled_activity")
    expected: list[dict] = []
    for step in activity:
        if not isinstance(step, dict) or step.get("identity") not in ACTIVITY_IDENTITIES:
            raise ValueError("controlled_activity has an unknown identity")
        call = step.get("call")
        actor = ACTIVITY_IDENTITIES[step["identity"]]
        if call == "firestore_get_document":
            for key in step.get("keys") or []:
                expected.append(
                    {
                        "step": f"firestore.get {key}",
                        "service_name": "firestore.googleapis.com",
                        "operation": "firestore.documents.get",
                        "actor_identity": actor,
                        "document_id": key,
                        "resource": step.get("resource") or "sensitive-documents",
                    }
                )
        elif call == "sign_in_and_retain_token":
            target_role = step.get("target_role") or "analytics"
            expected.append(
                {
                    "step": f"firebase.auth.signInWithPassword ({actor} role={target_role})",
                    "service_name": "identitytoolkit.googleapis.com",
                    "operation": "firebase.auth.signInWithPassword",
                    "actor_identity": actor,
                }
            )
        elif call == "firestore_get_with_retained_token":
            for key in step.get("keys") or []:
                expected.append(
                    {
                        "step": f"retained_token.firestore.get {key}",
                        "service_name": "firestore.googleapis.com",
                        "operation": "firestore.documents.get",
                        "actor_identity": actor,
                        "document_id": key,
                        "resource": step.get("resource") or "customer-records",
                    }
                )
        elif call == "document_service_process":
            cust_id = step.get("customer_id") or "CUST001"
            expected.append(
                {
                    "step": f"document_service.process {cust_id}",
                    "service_name": "document_service",
                    "operation": "document_service.process",
                    "actor_identity": actor,
                    "document_id": cust_id,
                    "resource": "document-service",
                }
            )
        elif call == "document_service_process_burst":
            for cust_id in step.get("customer_ids") or []:
                expected.append(
                    {
                        "step": f"document_service.process {cust_id}",
                        "service_name": "document_service",
                        "operation": "document_service.process",
                        "actor_identity": actor,
                        "document_id": cust_id,
                        "resource": "document-service",
                    }
                )
        else:
            raise ValueError(f"unsupported controlled_activity call {call!r}")
    if not expected:
        raise ValueError("controlled_activity produced zero expected steps")
    return expected


def expected_activity_steps(sc: dict) -> list[str]:
    return [item["step"] for item in expected_activity_specs(sc)]


def classify_activity(results: list[dict], expected_steps: list[str] | None = None) -> tuple[str, list[dict]]:
    if not results:
        return "ACTIVITY_FAILED", [{"outcome": "NO_ACTIVITY", "steps": [], "recovery": "No activity step ran."}]
    failed = [r for r in results if r.get("outcome") != "ALLOWED"]
    actual = Counter(r.get("step") for r in results)
    expected = Counter(expected_steps) if expected_steps is not None else actual
    missing, unexpected = list((expected - actual).elements()), list((actual - expected).elements())
    if not failed and not missing and not unexpected:
        return "EXECUTED", []
    by: dict[str, list[str]] = {}
    for r in failed:
        by.setdefault(r.get("outcome") or "UNKNOWN", []).append(r.get("step"))
    problems = [
        {"outcome": o, "steps": steps, "recovery": ACTIVITY_RECOVERY.get(o, "Inspect step detail and reset the lab.")}
        for o, steps in sorted(by.items())
    ]
    if missing or unexpected:
        problems.append(
            {
                "outcome": "ACTIVITY_INCOMPLETE",
                "steps": missing,
                "unexpected_steps": unexpected,
                "recovery": "Inspect activity results and reset before re-running.",
            }
        )
    successful = any(r.get("outcome") == "ALLOWED" and r.get("step") in expected for r in results)
    return ("ACTIVITY_PARTIAL" if successful else "ACTIVITY_FAILED"), problems


def _scenario_files(rt: Runtime) -> dict[str, dict]:
    from ..core.scenario_registry import get_registry

    return {s["id"]: s for s in get_registry(rt.settings.fixture_dir).all()}


def list_scenarios(rt: Runtime) -> list[dict]:
    return [
        {k: v for k, v in s.items() if k != "setup_operations"} | {"setup_operation_count": len(s["setup_operations"])}
        for s in sorted(_scenario_files(rt).values(), key=lambda s: s["number"])
    ]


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
        checks = validate_ops(ops, env, rt.lab, "scenario")
    except SafetyError as exc:
        raise ServiceError(403, "safety_rejected", str(exc)) from exc
    token = inc.new_token()
    revision = environment_revision(env)
    with session_scope() as db:
        inc.record_operation(
            db,
            "scenario_preview",
            scenario_id,
            {"token": token, "revision": revision, "expires_at": approval_expiry(rt.settings.approval_ttl_seconds).isoformat()},
            status="PENDING",
        )
    return {
        "scenario": {k: v for k, v in sc.items() if k != "setup_operations"},
        "mode": rt.settings.mode,
        "planned_changes": [describe_op(o, env) for o in ops],
        "activity": sc["controlled_activity"],
        "safety_checks": checks,
        "operation_token": token,
        "environment_revision": revision,
        "requires_approval": not rt.settings.is_fixture,
        "dry_run": rt.settings.dry_run and not rt.settings.is_fixture,
        "warning": "Applies a controlled authorization deviation to synthetic Firebase lab resources."
        if ops
        else "No authorization configuration change; executes bounded controlled activity only.",
    }


def render_dataset(rt: Runtime, dataset: str, run_id: str | None = None) -> tuple[list[dict], dict]:
    if dataset not in DATASETS:
        raise not_found(f"dataset {dataset}")
    raw = json.loads((DATA_DIR / "events" / DATASETS[dataset]).read_text(encoding="utf-8"))
    run = run_id or uuid.uuid4().hex[:8]
    now = utcnow()
    max_off = max(r["_offset_seconds"] for r in raw["records"])
    base = now - timedelta(seconds=max_off + 5)
    text = json.dumps(raw["records"]).replace("cred:fx-elevated-sess-01", f"cred:fx-{run[:8]}-01")
    records = rt.lab.render(json.loads(text))
    for idx, rec in enumerate(records):
        off = rec.pop("_offset_seconds")
        ts = (base + timedelta(seconds=off)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec["timestamp"] = ts
        rec["request_timestamp"] = ts
        rec["response_timestamp"] = ts
        rec["event_id"] = f"{dataset}-{run}-{idx:03d}"
        rec["project_id"] = rt.lab.project_id
        rec["_aegis_exercise"] = f"run-{run}"
        if "token_expires_at" not in rec and rec.get("issued_credential_ref"):
            rec["token_expires_at"] = (base + timedelta(seconds=off + 3600)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return records, {"run_id": run, "base_time": base.isoformat(), "labels": raw.get("labels", {}), "description": raw.get("description")}


def replay(rt: Runtime, dataset: str) -> dict:
    """Offline prerecorded dataset replay (strictly blocked in Live Firebase mode)."""
    if not rt.settings.is_fixture:
        raise conflict("replay_disallowed_live_firebase", "Synthetic dataset replay is blocked in Live Firebase mode.")
    records, meta = render_dataset(rt, dataset)
    result = inc.ingest_records(rt, records, "fixture")
    return {"dataset": dataset, "data_source": "fixture", **meta, **result}


def run(rt: Runtime, scenario_id: str, req: ScenarioRunRequest, run_id: str | None = None, preconsumed: bool = False, approved_setup_ops: list[ChangeOp] | None = None) -> dict:
    owner_id, fencing_token = _intent_owner_var.get()
    sc = _get(rt, scenario_id)
    ops = approved_setup_ops if approved_setup_ops is not None else _ops(rt, sc)
    with rt.exclusive("scenario_service.run"):
        env = rt.environment(fresh=True)
        if not rt.settings.is_fixture and not preconsumed:
            if not (req.operation_token and req.approved_by and req.acknowledge):
                raise bad_request("approval_required", "Live Firebase requires an approved authorization token.")
            with session_scope() as db:
                inc._consume_operation(db, "scenario_preview", scenario_id, req.operation_token, environment_revision(env))
        try:
            if not rt.settings.is_fixture:
                validate_project(rt.adapter)
            validate_ops(ops, env, rt.lab, "scenario")
        except SafetyError as exc:
            raise ServiceError(403, "safety_rejected", str(exc)) from exc

        window_start = utcnow().replace(microsecond=0) - timedelta(minutes=10)
        dry = rt.settings.dry_run and not rt.settings.is_fixture
        details = {
            "match": [] if dry else inc.ops_match_entries(ops),
            "window_start": window_start.isoformat(),
            "dry_run": dry,
            "window_end": (utcnow() + timedelta(minutes=30)).isoformat(),
            "ops": [f"{o.op}:{o.target}:{o.collection or o.claim_key or ''}" for o in ops],
        }
        records, meta = render_dataset(rt, f"scenario_{sc['number']}", run_id) if rt.settings.is_fixture else (None, None)
        if rt.settings.is_fixture:
            details["boundary"] = {"id": f"run-{meta['run_id']}", "at": (datetime.fromisoformat(meta["base_time"]) - timedelta(seconds=1)).isoformat()}
        elif not rt.settings.dry_run:
            details["boundary"] = {"id": f"run-{run_id or uuid.uuid4().hex[:8]}", "at": utcnow().replace(microsecond=0).isoformat()}
        with session_scope() as db:
            op = inc.record_operation(db, "scenario_setup", scenario_id, details, approved_by=req.approved_by)
            op.scenario_id, op.run_id = scenario_id, run_id

        if rt.settings.is_fixture:
            if owner_id and fencing_token:
                from . import lab_controller
                from .lab_reset import ops_digest

                results = []
                digest = ops_digest(ops)
                for idx, op_item in enumerate(ops):
                    intent_id = lab_controller.begin_operation_intent(
                        rt.settings.environment_id, "workflow", owner_id, run_id, fencing_token, digest, idx, op_item.model_dump(mode="json")
                    )
                    res = rt.adapter.apply_changes([op_item])
                    item = res[0] if res else {"op": op_item.op, "target": op_item.target, "status": "failed"}
                    results.append(item)
                    lab_controller.finish_operation_intent(intent_id, "APPLIED" if item.get("status") == "applied" else "FAILED", item)
                    if item.get("status") != "applied":
                        break
            else:
                results = rt.adapter.apply_changes(ops)
            if not results_match_operations(ops, results):
                return {"scenario_id": scenario_id, "mode": "fixture", "status": "SETUP_FAILED", "setup_results": results, "partially_applied": "unknown"}
            rt.environment(fresh=True)
            ingest = inc.ingest_records(rt, records, "fixture")
            return {
                "scenario_id": scenario_id,
                "mode": "fixture",
                "setup_results": results,
                "events": meta,
                **ingest,
                "note": "Fixture scenario: offline Firebase state mutated and labeled fixture evidence replayed.",
            }

        if rt.settings.dry_run:
            return {
                "scenario_id": scenario_id,
                "mode": "firebase",
                "status": "DRY_RUN",
                "setup_results": rt.adapter.apply_changes(ops, dry_run=True),
                "activity_results": [],
                "note": "AEGIS_DRY_RUN=true: fail-closed mutation guard active; no Firebase state changed.",
            }

        try:
            expected_specs = expected_activity_specs(sc)
            expected_steps = [item["step"] for item in expected_specs]
        except ValueError as exc:
            return {"scenario_id": scenario_id, "mode": "firebase", "status": "SETUP_FAILED", "setup_results": [], "error": f"invalid controlled_activity: {exc}"}

        try:
            if owner_id and fencing_token:
                from . import lab_controller
                from .lab_reset import ops_digest

                results = []
                digest = ops_digest(ops)
                for idx, op_item in enumerate(ops):
                    intent_id = lab_controller.begin_operation_intent(
                        rt.settings.environment_id, "workflow", owner_id, run_id, fencing_token, digest, idx, op_item.model_dump(mode="json")
                    )
                    res = rt.adapter.apply_changes([op_item], dry_run=False, correlation_id=run_id, exercise=f"run-{run_id}")
                    item = res[0] if res else {"op": op_item.op, "target": op_item.target, "status": "failed"}
                    results.append(item)
                    lab_controller.finish_operation_intent(intent_id, "APPLIED" if item.get("status") == "applied" else "FAILED", item)
                    if item.get("status") != "applied":
                        break
            else:
                results = rt.adapter.apply_changes(ops, dry_run=False, correlation_id=run_id, exercise=f"run-{run_id}")
        except Exception as exc:  # noqa: BLE001
            return {
                "scenario_id": scenario_id,
                "mode": "firebase",
                "status": "SETUP_FAILED",
                "setup_results": [],
                "error": f"{type(exc).__name__}: {exc}"[:300],
                "partially_applied": "unknown",
                "recovery_steps": ["Refresh Firebase discovery and run Lab Reset."],
            }

        if not results_match_operations(ops, results):
            applied = [r for r in results if isinstance(r, dict) and r.get("status") == "applied"] if isinstance(results, list) else []
            return {
                "scenario_id": scenario_id,
                "mode": "firebase",
                "status": "SETUP_FAILED",
                "setup_results": results,
                "partially_applied": True if applied else "unknown",
                "recovery_steps": ["Refresh discovery and run Lab Reset."],
            }

        if run_id and preconsumed:
            from .scenario_workspace import capture_configured_attack

            capture_configured_attack(rt, scenario_id, run_id)

        if str(REPO_ROOT / "lab") not in sys.path:
            sys.path.insert(0, str(REPO_ROOT / "lab"))
        import scenarios as lab_scenarios

        activity_prefix = f"activity-{uuid.uuid4().hex}"
        record_result = None
        if run_id and preconsumed:
            from ..models import ScenarioRunRow
            from sqlalchemy import select
            with session_scope() as db:
                run_row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.environment_id == rt.settings.environment_id, ScenarioRunRow.run_id == run_id)).one()
                run_details = json.loads(run_row.details_json or "{}")
                run_details["activity_requests"] = [
                    {**spec, "request_id": f"{activity_prefix}-{index}", "outcome": "PENDING",
                     "actor_uid": rt.lab.identity_uid(spec["actor_identity"])}
                    for index, spec in enumerate(expected_specs)
                ]
                run_row.details_json = json.dumps(run_details, default=str)
            def record_result(result):
                with session_scope() as db:
                    current = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.environment_id == rt.settings.environment_id, ScenarioRunRow.run_id == run_id)).one()
                    details = json.loads(current.details_json or "{}")
                    for item in details.get("activity_requests") or []:
                        if item.get("request_id") == result.get("request_id"):
                            item.update(outcome=result.get("outcome"), detail=result.get("detail"))
                            break
                    current.details_json = json.dumps(details, default=str)
        try:
            activity = lab_scenarios.run_activity(rt.adapter, sc, correlation_id=activity_prefix, run_id=run_id, workflow_id=owner_id, record_result=record_result)
        except Exception as exc:  # noqa: BLE001
            activity = {"results": [{"step": "activity", "outcome": "UNKNOWN", "detail": f"{type(exc).__name__}: {exc}"[:300]}]}

        status, problems = classify_activity(activity["results"], expected_steps)
        for result, exp in zip(activity["results"], expected_specs):
            result.update({k: v for k, v in exp.items() if k != "step"})

        # Immediately drain Firebase telemetry & run detection for this live activity
        from .event_listener import poll_now

        ingestion_error = None
        drift_refreshed = False
        try:
            poll_now(rt)
            # check_drift already publishes a fresh environment in Runtime.
            drift_refreshed = rt.settings.drift_check_enabled
            if rt.log_poller is not None and rt.log_poller.last_error:
                ingestion_error = rt.log_poller.last_error[:300]
        except Exception as exc:  # noqa: BLE001
            ingestion_error = f"{type(exc).__name__}: {exc}"[:300]

        if not drift_refreshed:
            try:
                rt.environment(fresh=True)
            except ServiceError:
                pass

        note = {
            "EXECUTED": "Setup applied and controlled Firebase user requests succeeded; telemetry ingested from cloud responses and local Document Service.",
            "ACTIVITY_PARTIAL": "Setup applied cleanly, though one or more controlled probes did not succeed; inspect evidence.",
            "ACTIVITY_FAILED": "Setup applied cleanly, but controlled Firebase requests did not execute successfully.",
        }[status]
        return {
            "scenario_id": scenario_id,
            "mode": "firebase",
            "status": status,
            "setup_results": results,
            "activity_results": activity["results"],
            "activity_problems": problems,
            "ingestion_error": ingestion_error,
            "note": note,
        }
