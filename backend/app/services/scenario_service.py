"""Controlled scenario definitions, preview, run and prerecorded event replay."""
from __future__ import annotations

import contextvars
import json
import sys
import uuid
from collections import Counter
from datetime import datetime, timedelta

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
from ..core.safety import SafetyError, approval_expiry, validate_account, validate_ops
from ..core.threat_intelligence import credential_ref
from ..database import session_scope
from ..errors import ServiceError, bad_request, not_found
from ..schemas import ChangeOp, ScenarioRunRequest
from . import incident_service as inc
from .runtime import Runtime

DATASETS = {"normal": "normal_events.json", **{f"scenario_{i}": f"scenario_{i}_events.json" for i in range(1, 5)}}
ACTIVITY_IDENTITIES = {"reports": "lab-reports-user", "document": "lab-document-user"}
ACTIVITY_RECOVERY = {
    "NO_TEST_CREDENTIALS": "Configure and validate the controlled test profile for {principal} (AEGIS_REPORTS_TEST_PROFILE / "
                           "AEGIS_DOCUMENT_TEST_PROFILE must resolve to the lab user with its designated key), then reset and re-run.",
    "INVALID_CREDENTIAL": "The designated test access key of {principal} is invalid or inactive. Run Lab Reset with "
                          "'re-activate designated keys', confirm the profile's key matches the designated key, then re-run.",
    "ACCESS_DENIED": "AWS denied the scenario activity even after the propagation retries (IAM propagation delay, an "
                     "organization SCP or a leftover containment deny). Reset the lab, confirm the baseline, then re-run.",
    "SESSION_EXPIRED": "The controlled session expired; reset the lab and re-run.",
    "NETWORK_ERROR": "A network error prevented the activity; check connectivity, reset the lab and re-run.",
    "THROTTLED": "AWS throttled the activity; wait a minute, reset the lab and re-run.",
    "MISSING_RESOURCE": "A lab resource or object is missing; check the Terraform-managed lab (terraform plan) before re-running.",
}


def required_principals(sc: dict) -> list[str]:
    """Controlled test identities the scenario's live activity runs as."""
    acts = sc.get("aws_activity") if isinstance(sc.get("aws_activity"), list) else []
    return sorted({ACTIVITY_IDENTITIES[a["identity"]] for a in acts if a.get("identity") in ACTIVITY_IDENTITIES})


def live_preconditions(rt: Runtime, sc: dict) -> list[dict]:
    """Read-only checks that must PASS before any live mutation: authorized operator identity in the lab account and a
    validated test-profile binding for every identity the activity uses. Nothing is changed if one fails."""
    if rt.settings.is_fixture:
        return []
    checks = []
    try:
        checks.append(validate_account(rt.adapter))
    except SafetyError as exc:
        checks.append({"check": "operator identity", "status": "FAIL", "detail": str(exc)})
    binding = getattr(rt.adapter, "test_profile_binding", None)
    for principal in required_principals(sc):
        if binding is None:
            if not hasattr(rt.adapter, "test_session"):
                continue  # adapter without controlled test profiles (fixture-backed doubles): nothing to validate
            ok = rt.adapter.test_session(principal) is not None
            checks.append({"check": f"test profile {principal}", "status": "PASS" if ok else "FAIL",
                           "detail": "test session available" if ok else f"no controlled test session for {principal}"})
            continue
        b = binding(principal, refresh=True)
        checks.append({"check": f"test profile {principal}", "status": b["status"], "detail": b["detail"]})
    return checks


def expected_activity_specs(sc: dict) -> list[dict]:
    """Expand predefined activity into result labels and expected live event metadata."""
    activity = sc.get("aws_activity")
    if not isinstance(activity, list) or not activity:
        raise ValueError("scenario must specify controlled activity")
    expected = []
    for step in activity:
        if not isinstance(step, dict) or step.get("identity") not in ACTIVITY_IDENTITIES:
            raise ValueError("controlled activity has an unknown identity")
        call = step.get("call")
        actor = ACTIVITY_IDENTITIES[step["identity"]]
        if call == "s3_get_object":
            values, label = step.get("keys"), "GetObject {}"
            source, event_name, event_actor = "s3.amazonaws.com", "GetObject", actor
        elif call == "invoke_lambda":
            values, label = step.get("customer_ids"), "Invoke {}"
            source, event_name, event_actor = "lambda.amazonaws.com", "Invoke", actor
        elif call == "assume_role_then_get_item":
            if step.get("role") != "lab-analytics-role":
                raise ValueError("controlled role is not the designated analytics role")
            values, label = step.get("customer_ids"), "GetItem {} (role session)"
            expected.append({"step": "AssumeRole", "event_source": "sts.amazonaws.com", "event_name": "AssumeRole",
                             "actor_identity": actor})
            source, event_name, event_actor = "dynamodb.amazonaws.com", "GetItem", step["role"]
        else:
            raise ValueError("scenario contains an unsupported controlled activity")
        if not isinstance(values, list) or not values or any(not isinstance(x, str) or not x for x in values):
            raise ValueError("controlled activity has no valid targets")
        expected.extend({"step": label.format(value), "event_source": source, "event_name": event_name,
                         "actor_identity": event_actor} for value in values)
    by_label = {}
    for item in expected:
        prior = by_label.setdefault(item["step"], item)
        if prior != item:
            raise ValueError("controlled activity contains ambiguous duplicate result labels")
    return expected


def expected_activity_steps(sc: dict) -> list[str]:
    return [item["step"] for item in expected_activity_specs(sc)]


def classify_activity(results: list[dict], expected_steps: list[str] | None = None) -> tuple[str, list[dict]]:
    """EXECUTED only when every activity step was ALLOWED (the scenario setup grants it). Otherwise ACTIVITY_PARTIAL /
    ACTIVITY_FAILED with one actionable recovery step per failure class (never reported as a successful execution)."""
    if not results:
        return "ACTIVITY_FAILED", [{"outcome": "NO_ACTIVITY", "steps": [], "recovery": "No activity step ran; check the scenario definition."}]
    failed = [r for r in results if r.get("outcome") != "ALLOWED"]
    actual = Counter(r.get("step") for r in results)
    expected = Counter(expected_steps) if expected_steps is not None else actual
    missing, unexpected = list((expected - actual).elements()), list((actual - expected).elements())
    if not failed and not missing and not unexpected:
        return "EXECUTED", []
    by: dict[str, list[str]] = {}
    for r in failed:
        by.setdefault(r.get("outcome") or "UNEXPECTED_ERROR", []).append(r.get("step"))
    problems = [{"outcome": o, "steps": steps, "recovery": ACTIVITY_RECOVERY.get(o, "Inspect the step detail, reset the lab and re-run.")}
                for o, steps in sorted(by.items())]
    if missing or unexpected:
        problems.append({"outcome": "ACTIVITY_INCOMPLETE", "steps": missing,
                         "unexpected_steps": unexpected,
                         "recovery": "Inspect the controlled activity results, reset the lab and re-run."})
    successful = any(r.get("outcome") == "ALLOWED" and r.get("step") in expected for r in results)
    return ("ACTIVITY_PARTIAL" if successful else "ACTIVITY_FAILED"), problems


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
    owner_id, fencing_token = _intent_owner_var.get()
    sc = _get(rt, scenario_id)
    ops = _ops(rt, sc)
    tag = (rt.settings.tag_key, rt.settings.tag_value)
    with rt.exclusive("scenario_service.run"):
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

        window_start = utcnow().replace(microsecond=0) - timedelta(minutes=10)
        dry = rt.settings.dry_run and not rt.settings.is_fixture
        # A dry run changes nothing, so it records no match window (real changes in that window stay "observed").
        details = {"match": [] if dry else inc.ops_match_entries(ops), "window_start": window_start.isoformat(), "dry_run": dry,
                   "window_end": (utcnow() + timedelta(minutes=30)).isoformat(), "ops": [o.policy_name for o in ops]}
        records, meta = render_dataset(rt, f"scenario_{sc['number']}", run_id) if rt.settings.is_fixture else (None, None)
        if rt.settings.is_fixture:
            # The run starts a new exercise just before its (rebased) first event.
            details["boundary"] = {"id": f"run-{meta['run_id']}",
                                   "at": (datetime.fromisoformat(meta["base_time"]) - timedelta(seconds=1)).isoformat()}
        elif not rt.settings.dry_run:
            # CloudTrail eventTime has whole-second precision: the boundary is floored to the second so the run's own
            # first setup call (same second, later sub-second) is never assigned to the previous exercise.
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
                for idx, op in enumerate(ops):
                    intent_id = lab_controller.begin_operation_intent(
                        rt.settings.environment_id, "workflow", owner_id, run_id, fencing_token,
                        digest, idx, op.model_dump(mode="json"),
                    )
                    res = rt.adapter.apply_changes([op])
                    item = res[0] if res else {"op": op.op, "target": op.target, "status": "failed"}
                    results.append(item)
                    lab_controller.finish_operation_intent(
                        intent_id, "APPLIED" if item.get("status") == "applied" else "FAILED", item
                    )
                    if item.get("status") != "applied":
                        break
            else:
                results = rt.adapter.apply_changes(ops)
            if not results_match_operations(ops, results):
                return {"scenario_id": scenario_id, "mode": "fixture", "status": "SETUP_FAILED", "setup_results": results,
                        "partially_applied": "unknown", "recovery_steps": ["Inspect the fixture state and reset the lab."]}
            rt.environment(fresh=True)
            ingest = inc.ingest_records(rt, records, "fixture")
            return {"scenario_id": scenario_id, "mode": "fixture", "setup_results": results, "events": meta, **ingest,
                    "note": "Fixture scenario: simulated lab configuration changed and labelled fixture events replayed."}

        if rt.settings.dry_run:
            return {"scenario_id": scenario_id, "mode": "aws", "status": "DRY_RUN",
                    "setup_results": rt.adapter.apply_changes(ops, dry_run=True), "activity_results": [],
                    "note": "AEGIS_DRY_RUN=true: no AWS configuration was changed and no activity was executed."}

        try:
            expected_specs = expected_activity_specs(sc)
            expected_steps = [item["step"] for item in expected_specs]
        except ValueError as exc:
            return {"scenario_id": scenario_id, "mode": "aws", "status": "SETUP_FAILED", "setup_results": [],
                    "error": f"invalid controlled activity: {exc}", "partially_applied": False,
                    "recovery_steps": ["Correct the scenario definition before re-running."]}
        try:
            if owner_id and fencing_token:
                from . import lab_controller
                from .lab_reset import ops_digest

                results = []
                digest = ops_digest(ops)
                for idx, op in enumerate(ops):
                    intent_id = lab_controller.begin_operation_intent(
                        rt.settings.environment_id, "workflow", owner_id, run_id, fencing_token,
                        digest, idx, op.model_dump(mode="json"),
                    )
                    res = rt.adapter.apply_changes([op], dry_run=False)
                    item = res[0] if res else {"op": op.op, "target": op.target, "status": "failed"}
                    results.append(item)
                    lab_controller.finish_operation_intent(
                        intent_id, "APPLIED" if item.get("status") == "applied" else "FAILED", item
                    )
                    if item.get("status") != "applied":
                        break
            else:
                results = rt.adapter.apply_changes(ops, dry_run=False)
        except Exception as exc:  # noqa: BLE001 - changes may have started: never reported as success
            return {"scenario_id": scenario_id, "mode": "aws", "status": "SETUP_FAILED", "setup_results": [],
                    "error": f"{type(exc).__name__}: {exc}"[:300], "partially_applied": "unknown",
                    "recovery_steps": ["Refresh discovery to see which setup changes exist, then run Lab Reset."]}
        if not results_match_operations(ops, results):
            applied = [r for r in results if isinstance(r, dict) and r.get("status") == "applied"] if isinstance(results, list) else []
            return {"scenario_id": scenario_id, "mode": "aws", "status": "SETUP_FAILED", "setup_results": results,
                    "partially_applied": True if applied else "unknown",
                    "recovery_steps": ["Refresh discovery and run Lab Reset; the setup outcome may be incomplete or unknown."]}
        if run_id and preconsumed:
            # Capture actual configuration before controlled activity can spend minutes waiting for IAM propagation.
            from .scenario_workspace import capture_configured_attack
            capture_configured_attack(rt, scenario_id, run_id)
        if str(REPO_ROOT / "lab") not in sys.path:
            sys.path.insert(0, str(REPO_ROOT / "lab"))
        import scenarios as lab_scenarios  # lab/scenarios.py

        sessions = {"reports": rt.adapter.test_session("lab-reports-user"), "document": rt.adapter.test_session("lab-document-user")}
        role_arns = {"lab-analytics-role": rt.lab.arn("lab-analytics-role")}
        try:
            activity = lab_scenarios.run_activity(sc["aws_activity"], {k: v for k, v in sessions.items() if v}, rt.lab.names, role_arns)
        except Exception as exc:  # noqa: BLE001 - setup is applied; the activity outcome is unknown
            activity = {"results": [{"step": "activity", "outcome": "UNEXPECTED_ERROR", "detail": f"{type(exc).__name__}: {exc}"[:300]}]}
        for issued in activity.pop("issued_sessions", []):
            rt.adapter.role_sessions[credential_ref(issued["access_key_id"])] = issued["session"]  # memory only
        status, problems = classify_activity(activity["results"], expected_steps)
        if status == "EXECUTED":
            metadata = {item["step"]: item for item in expected_specs}
            for result in activity["results"]:
                result.update({k: v for k, v in metadata[result["step"]].items() if k != "step"})
        try:
            rt.environment(fresh=True)
        except ServiceError:
            pass  # reported by the runtime status; the run outcome below does not depend on it
        note = {"EXECUTED": "Setup applied and every controlled activity step succeeded. Events arrive through CloudTrail -> "
                            "EventBridge -> SQS (minutes) and global IAM events through the trail's S3 logs (5-15 minutes).",
                "ACTIVITY_PARTIAL": "Setup applied but some controlled activity steps did not succeed; detection evidence may be "
                                    "incomplete. See activity_problems.",
                "ACTIVITY_FAILED": "Setup applied but NO controlled activity step succeeded: the scenario was not executed. "
                                   "Reset the lab, fix the reported problem and re-run."}[status]
        return {"scenario_id": scenario_id, "mode": "aws", "status": status, "setup_results": results,
                "activity_results": activity["results"], "activity_problems": problems, "note": note}
