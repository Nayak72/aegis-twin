"""Controlled GCP scenario definitions, preview, activation, and offline fixture replay."""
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
from ..core.safety import SafetyError, approval_expiry, validate_ops, validate_project
from ..core.threat_intelligence import credential_ref
from ..database import session_scope
from ..errors import ServiceError, bad_request, conflict, not_found
from ..schemas import ChangeOp, ScenarioRunRequest
from . import incident_service as inc
from .runtime import Runtime

DATASETS = {"normal": "normal_events.json", **{f"scenario_{i}": f"scenario_{i}_events.json" for i in range(1, 5)}}
ACTIVITY_IDENTITIES = {"reports": "reports", "document-caller": "document-caller"}
ACTIVITY_RECOVERY = {
    "NO_TEST_CREDENTIALS": "Configure impersonation credentials for {principal} and reset before re-running.",
    "SA_DISABLED": "Controlled service account {principal} is disabled; run Lab Reset with re-enable SAs when safe.",
    "ACCESS_DENIED": "GCP denied the scenario activity even after IAM propagation retries; reset and verify baseline.",
    "AUTHENTICATION_FAILED": "Cloud Run / GCP token authentication failed (401); check OIDC audience and ADC setup.",
    "CREDENTIAL_EXPIRED": "Temporary credential expired; reset the lab and re-run.",
    "NETWORK_ERROR": "Network error calling GCP endpoint; inspect connectivity and re-run.",
    "THROTTLED": "GCP quota/rate limit reached (429); wait briefly and re-run.",
    "MISSING_RESOURCE": "Lab resource missing; verify Terraform deployment before re-running.",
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
    binding = getattr(rt.adapter, "test_identity_binding", None)
    for principal in required_principals(sc):
        if binding is None:
            continue
        b = binding(principal, refresh=True)
        checks.append({"check": f"test identity {principal}", "status": b["status"], "detail": b["detail"]})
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
        if call == "gcs_get_object":
            values, label = step.get("keys"), "storage.objects.get {}"
            source, op_name, op_actor = "storage.googleapis.com", "storage.objects.get", actor
        elif call == "cloud_run_invoke":
            values, label = step.get("customer_ids"), "run.routes.invoke {}"
            source, op_name, op_actor = "document_service", "run.routes.invoke", actor
        elif call == "impersonate_then_firestore_get":
            if step.get("target_sa") != "analytics":
                raise ValueError("controlled target_sa must be analytics")
            values, label = step.get("customer_ids"), "GetDocument {} (impersonated)"
            expected.append(
                {
                    "step": "GenerateAccessToken analytics",
                    "service_name": "iamcredentials.googleapis.com",
                    "operation": "iam.serviceAccounts.getAccessToken",
                    "actor_identity": actor,
                }
            )
            source, op_name, op_actor = "firestore.googleapis.com", "datastore.entities.get", step["target_sa"]
        else:
            raise ValueError(f"unsupported controlled_activity call {call!r}")
        if not isinstance(values, list) or not values:
            raise ValueError("controlled_activity step has no targets")
        expected.extend(
            {"step": label.format(val), "service_name": source, "operation": op_name, "actor_identity": op_actor}
            for val in values
        )
    by_label = {}
    for item in expected:
        prior = by_label.setdefault(item["step"], item)
        if prior != item:
            raise ValueError("controlled_activity contains duplicate step labels")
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
        "warning": "Applies a deliberately risky, lab-only IAM change to synthetic GCP resources."
        if ops
        else "No IAM change; runs bounded controlled activity only.",
    }


def render_dataset(rt: Runtime, dataset: str, run_id: str | None = None) -> tuple[list[dict], dict]:
    if dataset not in DATASETS:
        raise not_found(f"dataset {dataset}")
    raw = json.loads((DATA_DIR / "events" / DATASETS[dataset]).read_text(encoding="utf-8"))
    run = run_id or uuid.uuid4().hex[:8]
    now = utcnow()
    max_off = max(r["_offset_seconds"] for r in raw["records"])
    base = now - timedelta(seconds=max_off + 5)
    text = json.dumps(raw["records"]).replace("imp-fx-token-01", f"imp-{run[:8]}-01")
    records = rt.lab.render(json.loads(text))
    for rec in records:
        off = rec.pop("_offset_seconds")
        ts = (base + timedelta(seconds=off)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec["timestamp"] = ts
        proto = rec.get("protoPayload") or {}
        resp = proto.get("response") or {}
        if str(resp.get("expireTime", "")).startswith("OFFSET+"):
            resp["expireTime"] = (base + timedelta(seconds=int(resp["expireTime"][7:]))).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec["insertId"] = f"{rec.get('insertId', 'fx')}-r{run}"
        rec["_aegis_exercise"] = f"run-{run}"
    return records, {"run_id": run, "base_time": base.isoformat(), "labels": raw.get("labels", {}), "description": raw.get("description")}


def replay(rt: Runtime, dataset: str) -> dict:
    """Offline prerecorded dataset replay (strictly rejected in Live GCP mode)."""
    if not rt.settings.is_fixture:
        raise conflict("replay_disallowed_live_gcp", "Synthetic dataset replay is blocked in Live GCP mode.")
    records, meta = render_dataset(rt, dataset)
    result = inc.ingest_records(rt, records, "fixture")
    return {"dataset": dataset, "data_source": "fixture", **meta, **result}


def run(rt: Runtime, scenario_id: str, req: ScenarioRunRequest, run_id: str | None = None, preconsumed: bool = False) -> dict:
    owner_id, fencing_token = _intent_owner_var.get()
    sc = _get(rt, scenario_id)
    ops = _ops(rt, sc)
    with rt.exclusive("scenario_service.run"):
        env = rt.environment(fresh=True)
        if not rt.settings.is_fixture and not preconsumed:
            if not (req.operation_token and req.approved_by and req.acknowledge):
                raise bad_request("approval_required", "Live GCP requires a previewed operation token, approved_by, and acknowledge.")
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
            "ops": [f"{o.op}:{o.target}:{o.role}" for o in ops],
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
                "note": "Fixture scenario: offline GCP state mutated and labeled fixture LogEntries replayed.",
            }

        if rt.settings.dry_run:
            return {
                "scenario_id": scenario_id,
                "mode": "gcp",
                "status": "DRY_RUN",
                "setup_results": rt.adapter.apply_changes(ops, dry_run=True),
                "activity_results": [],
                "note": "AEGIS_DRY_RUN=true: no GCP IAM configuration changed and no controlled activity ran.",
            }

        try:
            expected_specs = expected_activity_specs(sc)
            expected_steps = [item["step"] for item in expected_specs]
        except ValueError as exc:
            return {"scenario_id": scenario_id, "mode": "gcp", "status": "SETUP_FAILED", "setup_results": [], "error": f"invalid controlled_activity: {exc}"}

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
                    res = rt.adapter.apply_changes([op_item], dry_run=False)
                    item = res[0] if res else {"op": op_item.op, "target": op_item.target, "status": "failed"}
                    results.append(item)
                    lab_controller.finish_operation_intent(intent_id, "APPLIED" if item.get("status") == "applied" else "FAILED", item)
                    if item.get("status") != "applied":
                        break
            else:
                results = rt.adapter.apply_changes(ops, dry_run=False)
        except Exception as exc:  # noqa: BLE001
            return {
                "scenario_id": scenario_id,
                "mode": "gcp",
                "status": "SETUP_FAILED",
                "setup_results": [],
                "error": f"{type(exc).__name__}: {exc}"[:300],
                "partially_applied": "unknown",
                "recovery_steps": ["Refresh GCP discovery and run Lab Reset."],
            }

        if not results_match_operations(ops, results):
            applied = [r for r in results if isinstance(r, dict) and r.get("status") == "applied"] if isinstance(results, list) else []
            return {
                "scenario_id": scenario_id,
                "mode": "gcp",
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

        clients = {
            lid: rt.adapter.test_client_bundle(lid)
            for lid in ("reports", "document-caller")
            if hasattr(rt.adapter, "test_client_bundle") and rt.adapter.test_client_bundle(lid) is not None
        }
        sa_emails = {"analytics": rt.lab.sa_email("analytics")}
        try:
            activity = lab_scenarios.run_activity(
                sc["controlled_activity"],
                clients,
                rt.lab.names,
                sa_emails,
                max_calls=rt.settings.max_probe_calls_per_run,
            )
        except Exception as exc:  # noqa: BLE001
            activity = {"results": [{"step": "activity", "outcome": "UNKNOWN", "detail": f"{type(exc).__name__}: {exc}"[:300]}]}

        for issued in activity.pop("issued_sessions", []):
            if hasattr(rt.adapter, "impersonation_credentials"):
                rt.adapter.impersonation_credentials[credential_ref(issued["id"])] = issued
        status, problems = classify_activity(activity["results"], expected_steps)
        if status == "EXECUTED":
            metadata = {item["step"]: item for item in expected_specs}
            for result in activity["results"]:
                result.update({k: v for k, v in metadata[result["step"]].items() if k != "step"})
        try:
            rt.environment(fresh=True)
        except ServiceError:
            pass
        note = {
            "EXECUTED": "Setup applied and controlled GCP activity succeeded. Audit and request logs arrive via Cloud Logging Sink -> Pub/Sub.",
            "ACTIVITY_PARTIAL": "Setup applied but some controlled steps failed; evidence may be incomplete.",
            "ACTIVITY_FAILED": "Setup applied but NO controlled step succeeded; reset the lab and inspect details.",
        }[status]
        return {
            "scenario_id": scenario_id,
            "mode": "gcp",
            "status": status,
            "setup_results": results,
            "activity_results": activity["results"],
            "activity_problems": problems,
            "note": note,
        }
