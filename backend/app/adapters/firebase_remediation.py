"""Live Firebase Spark remediation & environment adapter.

Performs administrative changes exclusively via ADC (`Identity Toolkit` + `Firestore` REST +
`Firebase Rules` REST) within conservative daily Spark quota bounds, while user-token probes
use non-administrative Firebase user ID tokens.
"""
from __future__ import annotations

from datetime import date
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import json
from pathlib import Path
import threading
import time
from typing import Any

from ..config import REPO_ROOT, Settings
from ..core.changes import environment_revision
from ..core.lab_model import IDENTITY_IDS, LabMap, approved_security_rules, firebase_lab_map, utcnow
from ..core.threat_intelligence import credential_ref
from ..errors import ServiceError
from ..schemas import ChangeOp, Environment
from .firebase_auth import (
    FIREBASERULES_BASE,
    FIRESTORE_BASE,
    admin_session,
    clear_retained_session_tokens,
    get_retained_session_token,
    retain_session_token,
    revoke_refresh_tokens,
    set_custom_user_claims,
    set_user_disabled,
    sign_in_user,
    validate_operator,
    verify_firebase_id_token,
)
from .firebase_discovery import (
    decode_firestore_doc,
    discover_environment,
    encode_firestore_value,
    get_firestore_doc_admin,
)
from .firebase_evidence import monitoring_health as fb_monitoring_health, record_telemetry_event
from .firebase_verification import run_probe as fb_run_probe
from .fixture import ProbeResult

_QUOTA_LOCK = threading.Lock()
_RESET_RESERVE_OPS = 100
_DISCOVERY_OPS = 12
_RECOVERY_QUOTA = ContextVar("firebase_recovery_quota", default=False)
_SOURCE = Path(__file__)
_LOADED_DIGEST = hashlib.sha256(_SOURCE.read_bytes()).digest()


def _validate_expected_previous(op: ChangeOp, ident) -> None:
    """Compare the approved operation's typed prior state to fresh discovery."""
    expected = op.expected_previous
    if expected is None:
        return
    if ident is None:
        raise RuntimeError(f"Cannot verify the previous state for {op.op}: identity is missing.")

    if op.op == "restore_firebase_claims":
        matches = isinstance(expected, dict) and expected == dict(ident.custom_claims or {})
    elif op.op in ("grant_firebase_claim", "revoke_firebase_claim"):
        matches = bool(op.claim_key) and ident.custom_claims.get(op.claim_key) == expected
    elif op.op in ("grant_collection_entitlement", "revoke_collection_entitlement"):
        matches = isinstance(expected, list) and sorted(expected) == sorted(ident.allowed_collections or [])
    elif op.op in ("grant_document_service_access", "revoke_document_service_access"):
        matches = isinstance(expected, bool) and ident.document_service_invoke == expected
    elif op.op == "set_firebase_user_enabled":
        # The simulator records the stored disabled flag, not the requested enabled value.
        matches = isinstance(expected, bool) and ident.disabled == expected
    elif isinstance(expected, dict):
        actual = {
            "allowed_collections": sorted(ident.allowed_collections or []),
            "document_service_invoke": ident.document_service_invoke,
            "disabled": ident.disabled,
            "session_min_auth_time": ident.session_min_auth_time,
            "block_elevated_claims": ident.block_elevated_claims,
        }
        expected = dict(expected)
        if isinstance(expected.get("allowed_collections"), list):
            expected["allowed_collections"] = sorted(expected["allowed_collections"])
        matches = all(key in actual and actual[key] == value for key, value in expected.items())
    else:
        matches = False
    if not matches:
        raise RuntimeError(f"Environment drift or invalid previous-state contract for {op.op} on {ident.id}; rediscover and reauthorize.")


def _get_doc_raw_admin(sess, project_id: str, db: str, collection: str, doc_id: str) -> tuple[dict[str, Any] | None, str | None]:
    url = f"{FIRESTORE_BASE}/projects/{project_id}/databases/{db}/documents/{collection}/{doc_id}"
    resp = sess.get(url, timeout=10)
    if resp.status_code == 404:
        return None, None
    if resp.status_code != 200:
        raise RuntimeError(f"Firestore GET {collection}/{doc_id} failed (HTTP {resp.status_code})")
    raw = resp.json()
    return decode_firestore_doc(raw), raw.get("updateTime")


def _patch_firestore_doc(
    sess,
    project_id: str,
    db: str,
    collection: str,
    doc_id: str,
    fields: dict[str, Any],
    *,
    expected_update_time: str | None = None,
) -> None:
    url = f"{FIRESTORE_BASE}/projects/{project_id}/databases/{db}/documents/{collection}/{doc_id}"
    params: list[tuple[str, str]] = [("updateMask.fieldPaths", str(k)) for k in fields.keys()]
    if expected_update_time:
        params.append(("currentDocument.updateTime", expected_update_time))
    payload = {"fields": {str(k): encode_firestore_value(v) for k, v in fields.items()}}
    resp = sess.patch(url, params=params, json=payload, timeout=12)
    if resp.status_code in (400, 409, 412) and expected_update_time:
        raise RuntimeError(f"Firestore concurrency drift on {collection}/{doc_id} (HTTP {resp.status_code}): refresh state before retrying.")
    if resp.status_code not in (200, 201):
        raise RuntimeError(f"Firestore PATCH {collection}/{doc_id} failed (HTTP {resp.status_code}): {resp.text[:200]}")


def _deploy_ruleset_from_file(sess, project_id: str, rules_path: Path) -> str:
    content = rules_path.read_text(encoding="utf-8")
    # Skip unnecessary ruleset creation if active release already has identical source
    rel_resp = sess.get(f"{FIREBASERULES_BASE}/projects/{project_id}/releases/cloud.firestore", timeout=10)
    if rel_resp.status_code == 200:
        cur_name = str(rel_resp.json().get("rulesetName") or "")
        if cur_name:
            rs = sess.get(f"{FIREBASERULES_BASE}/{cur_name}", timeout=10)
            if rs.status_code == 200:
                files = (rs.json().get("source") or {}).get("files") or []
                if files and files[0].get("content") == content:
                    return cur_name

    create_resp = sess.post(
        f"{FIREBASERULES_BASE}/projects/{project_id}/rulesets",
        json={"source": {"files": [{"name": "firestore.rules", "content": content}]}},
        timeout=15,
    )
    if create_resp.status_code not in (200, 201):
        raise RuntimeError(f"Failed creating Firestore ruleset (HTTP {create_resp.status_code}): {create_resp.text[:200]}")
    new_name = str(create_resp.json()["name"])
    upd_resp = sess.patch(
        f"{FIREBASERULES_BASE}/projects/{project_id}/releases/cloud.firestore",
        json={"release": {"name": f"projects/{project_id}/releases/cloud.firestore", "rulesetName": new_name}},
        timeout=15,
    )
    if upd_resp.status_code != 200:
        raise RuntimeError(f"Failed releasing Firestore ruleset (HTTP {upd_resp.status_code}): {upd_resp.text[:200]}")
    return new_name


class FirebaseLab:
    mode = "firebase"

    def __init__(self, settings: Settings, *, lab: LabMap | None = None):
        self.settings = settings
        self.lab: LabMap = lab or firebase_lab_map(settings)
        self._quota_file = settings.runtime_dir / "spark_quota.json"
        self._operator_lock = threading.Lock()
        self._operator_check: tuple[float, dict[str, Any]] | None = None

    def allowed_project(self) -> str:
        return self.settings.firebase_project_id

    @staticmethod
    def containment_code_changed() -> bool:
        # Never hot-reload a worker that owns live session tokens or an active mutation.
        try:
            return hashlib.sha256(_SOURCE.read_bytes()).digest() != _LOADED_DIGEST
        except OSError:
            return True

    @contextmanager
    def recovery_quota(self):
        token = _RECOVERY_QUOTA.set(True)
        try:
            yield
        finally:
            _RECOVERY_QUOTA.reset(token)

    def caller_project(self) -> str:
        return self.settings.firebase_project_id

    def validate_operator(self, *, refresh: bool = False) -> dict[str, Any]:
        # Concurrent refreshes share one successful check within the existing TTL.
        with self._operator_lock:
            cached = self._operator_check
            if not refresh and cached and (time.monotonic() - cached[0]) < 15.0 and cached[1].get("status") == "PASS":
                return cached[1]
            res = validate_operator(self.settings, self.lab)
            self._operator_check = (time.monotonic(), res)
            return res

    # ---- Spark daily quota tracker
    def _load_quota_data(self) -> dict[str, Any]:
        if not self._quota_file.exists():
            return {}
        try:
            loaded = json.loads(self._quota_file.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"Spark quota ledger {self._quota_file} is unreadable/corrupt: {exc}") from exc
        if not isinstance(loaded, dict):
            raise RuntimeError(f"Spark quota ledger {self._quota_file} has unexpected non-dict format.")
        return loaded

    def quota_status(self) -> dict[str, Any]:
        today = date.today().isoformat()
        with _QUOTA_LOCK:
            data = self._load_quota_data()
            day = data.get(today) or {"ops": 0, "runs": 0, "probes": 0}
            return {
                "date": today,
                "counter_scope": "application_estimated_local",
                "ops_today": int(day.get("ops", 0)),
                "max_firestore_ops_per_day": self.settings.max_firestore_ops_per_day,
                "reset_reserve_ops": _RESET_RESERVE_OPS,
                "workflow_ops_remaining": max(0, self.settings.max_firestore_ops_per_day - _RESET_RESERVE_OPS - int(day["ops"])),
                "runs_today": int(day.get("runs", 0)),
                "max_runs_per_day": self.settings.max_runs_per_day,
                "probes_today": int(day.get("probes", 0)),
            }

    def workflow_budget(self, activity: list[dict], changes: int, sessions: int) -> dict:
        """Estimate a normal run. Retries and drift still go through the per-call guard."""
        # Validation + activation gates, baseline, setup and snapshots, analysis and
        # simulation, containment validation/execution and outcome verification.
        discoveries = 14
        # Each journalled change rediscovers. Allow for two containment changes.
        change_cost = (changes + 2) * (_DISCOVERY_OPS + 1)
        activity_cost = sum(7 if step["service_name"] == "document_service" else 2 for step in activity)
        confirmations = 2 if self.settings.verification_retries else 1
        # Both baseline and outcome check Reporting + Document Service, plus
        # retained sessions and a separate containment probe.
        probes = confirmations * (2 * (2 + 7) + sessions + 7)
        needed = discoveries * _DISCOVERY_OPS + change_cost + activity_cost + probes
        quota = self.quota_status()
        return {"estimated_ops": needed, "remaining_ops": quota["workflow_ops_remaining"],
                "reset_reserve_ops": _RESET_RESERVE_OPS}

    def record_cloud_ops(self, kind: str, count: int = 1, *, run_id: str | None = None, estimated_ops: int | None = None) -> tuple[bool, str]:
        today = date.today().isoformat()
        with _QUOTA_LOCK:
            self._quota_file.parent.mkdir(parents=True, exist_ok=True)
            data = self._load_quota_data()
            day = dict(data.get(today) or {"ops": 0, "runs": 0, "probes": 0})
            per_run = dict(day.get("run_probes") or {})
            if kind == "probe" and run_id and int(per_run.get(run_id, 0)) + count > self.settings.max_probe_calls_per_run:
                return False, f"Per-run probe safety cap reached ({per_run.get(run_id, 0)}/{self.settings.max_probe_calls_per_run})."
            if kind == "run" and day["runs"] + count > self.settings.max_runs_per_day:
                return False, f"Daily Spark safety cap reached ({day['runs']}/{self.settings.max_runs_per_day} scenario runs today)."
            effective_cap = self.settings.max_firestore_ops_per_day
            # Baseline probes are shared by reset and ordinary activation. Only an
            # explicit recovery scope may spend the reserve.
            if not (_RECOVERY_QUOTA.get() and kind in ("reset", "recovery")):
                effective_cap = max(0, effective_cap - _RESET_RESERVE_OPS)
            cost = max(count, estimated_ops or count)
            # Check the estimate under the same lock as the run counter. Charge
            # the individual calls only, never the estimate itself.
            if day["ops"] + cost > effective_cap:
                return (
                    False,
                    f"Local Firestore budget insufficient for {kind}. Need {cost} estimated operations, "
                    f"{max(0, effective_cap - day['ops'])} remain ({day['ops']}/{effective_cap} used). "
                    "Retry after the daily budget resets.",
                )
            if kind in ("probe", "reset"):
                day["probes"] += count
                day["ops"] += cost
                if kind == "probe" and run_id:
                    per_run[run_id] = int(per_run.get(run_id, 0)) + count
                    day["run_probes"] = per_run
            elif kind == "run":
                day["runs"] += count
            else:
                day["ops"] += cost
            # Keep only the most recent 7 days of local quota counters
            trimmed = {k: v for k, v in sorted(data.items())[-6:]}
            trimmed[today] = day
            tmp = self._quota_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(trimmed, indent=2), encoding="utf-8")
            tmp.replace(self._quota_file)
        return True, "OK"

    # ---- Discovery & verification
    def discover(self) -> Environment:
        allowed_q, quota_msg = self.record_cloud_ops("recovery" if _RECOVERY_QUOTA.get() else "discovery", _DISCOVERY_OPS)
        if not allowed_q:
            raise ServiceError(429, "spark_quota_exceeded", quota_msg)
        op_check = self.validate_operator()
        env = discover_environment(self.settings, self.lab, operator_check=op_check)
        # Ensure LabMap holds discovered UIDs for all adapters/services
        for ident in env.identities:
            if ident.uid:
                self.lab.register_uid(ident.id, ident.uid)
        return env

    def probe(self, spec: dict[str, Any]) -> ProbeResult:
        return fb_run_probe(self, spec)

    def monitoring_health(self, detailed: bool = False) -> dict[str, Any]:
        _ = detailed
        info = fb_monitoring_health(self.settings)
        info["quota"] = self.quota_status()
        return info

    # ---- Retained session helper for Scenario 2
    def mint_and_retain_session(
        self,
        logical_id: str,
        target_role: str,
        *,
        correlation_id: str | None = None,
        exercise: str | None = None,
        run_id: str | None = None,
        workflow_id: str | None = None,
    ) -> dict[str, Any]:
        email = self.lab.identity_email(logical_id)
        allowed, reason = self.record_cloud_ops("probe", 1, run_id=run_id, estimated_ops=2)
        if not allowed:
            raise RuntimeError(reason)
        expected_uid = self.lab.identity_uid(logical_id)
        if not expected_uid:
            raise RuntimeError("Cannot issue a retained session before the laboratory identity is discovered.")
        controls = get_firestore_doc_admin(admin_session(self.settings), self.settings.firebase_project_id,
                                           self.settings.firestore_database or "(default)", "session_controls", expected_uid)
        if controls is None or controls.get("disabled") or controls.get("block_elevated_claims"):
            raise RuntimeError("The controlled session is blocked or its session controls are unavailable.")
        min_auth = int(controls.get("min_auth_time") or 0)
        wait_seconds = max(0.0, min_auth - time.time() + 0.2)
        if wait_seconds > 5:
            raise RuntimeError("The session watermark is too far in the future; check Firebase and host clock synchronization.")
        if wait_seconds:
            time.sleep(wait_seconds)
        tok_info = sign_in_user(self.settings, logical_id, email)
        sess_id = credential_ref(f"{logical_id}:{tok_info['auth_time']}:{correlation_id or ''}") or "cred:live-session"
        from datetime import datetime, timezone
        from ..database import session_scope
        from ..models import FirebaseSessionRow
        session_claims = {k: v for k, v in tok_info["claims"].items() if k in ("role", "elevated_role", "aegistwin_lab", "scopes", "email_verified")}
        with session_scope() as db:
            db.add(FirebaseSessionRow(
                id=sess_id, environment_id=self.settings.environment_id, workflow_id=workflow_id, run_id=run_id,
                identity_id=logical_id, uid=tok_info["localId"], claims_json=json.dumps(session_claims),
                auth_time=tok_info["auth_time"],
                issued_at=datetime.fromtimestamp(int(tok_info["claims"].get("iat") or tok_info["auth_time"]), tz=timezone.utc),
                expires_at=tok_info["expires_at"], verification_status="PENDING", containment_state="UNKNOWN",
            ))
        retain_session_token(
            sess_id,
            tok_info["idToken"],
            identity_id=logical_id,
            target_role=target_role,
            uid=tok_info["localId"],
            email=tok_info["email"],
            auth_time=tok_info["auth_time"],
            claims=tok_info["claims"],
            expires_at=tok_info["expires_at"],
        )
        now_iso = utcnow().isoformat()
        record_telemetry_event(
            {
                "service_name": "identitytoolkit.googleapis.com",
                "operation": "firebase.auth.signInWithPassword",
                "actor_identity": logical_id,
                "actor_uid": tok_info["localId"],
                "actor_email": tok_info["email"],
                "target_identity": target_role,
                "target_resources": [logical_id],
                "issued_credential_ref": sess_id,
                "token_expires_at": tok_info["expires_at"].isoformat(),
                "auth_time": tok_info["auth_time"],
                "claims_snapshot": {
                    k: v
                    for k, v in tok_info["claims"].items()
                    if k in ("role", "elevated_role", "aegistwin_lab", "scopes")
                },
                "session_metadata": {"token_available_in_memory": True, "auth_time": tok_info["auth_time"]},
                "http_status": 200,
                "outcome": "success",
                "request_timestamp": now_iso,
                "response_timestamp": now_iso,
                "correlation_id": correlation_id,
                "exercise": exercise,
                "evidence_source": "firebase_cloud_response",
                "project_id": self.settings.firebase_project_id,
            }
        )
        verified = verify_firebase_id_token(tok_info["idToken"], self.settings.firebase_project_id)
        if not expected_uid or tok_info["localId"] != expected_uid or verified.get("sub") != expected_uid:
            raise RuntimeError("Firebase session identity does not match the discovered laboratory user.")
        if verified.get("elevated_role") != target_role:
            raise RuntimeError("The issued Firebase token does not contain the approved elevated claim.")
        if int(verified.get("auth_time") or 0) < min_auth:
            raise RuntimeError("The issued session predates the approved session watermark; it was retained for recovery.")
        with session_scope() as db:
            saved_session = db.get(FirebaseSessionRow, sess_id)
            saved_session.verification_status = "VERIFIED"
        return {
            "session_id": sess_id,
            "uid": tok_info["localId"],
            "email": tok_info["email"],
            "auth_time": tok_info["auth_time"],
            "expires_at": tok_info["expires_at"].isoformat(),
            "claims": tok_info["claims"],
        }

    def get_retained_token(self, session_id: str) -> dict[str, Any] | None:
        return get_retained_session_token(session_id)

    def clear_retained_tokens(self) -> None:
        clear_retained_session_tokens()

    # ---- Controlled mutations (scenario setup, approved containment, rollback, lab reset)
    def apply_changes(
        self,
        ops: list[ChangeOp],
        dry_run: bool = False,
        *,
        correlation_id: str | None = None,
        exercise: str | None = None,
    ) -> list[dict[str, Any]]:
        if dry_run:
            return [
                {"op": op.op, "target": op.target, "status": "dry_run", "detail": op.description or op.op}
                for op in ops
            ]

        from lab.document_service.main import invalidate_runtime_token
        invalidate_runtime_token(self.settings.firebase_project_id)

        quota_kind = "reset" if _RECOVERY_QUOTA.get() or str(exercise or "").startswith("reset") else "mutation"
        allowed_quota, quota_msg = self.record_cloud_ops(quota_kind, max(1, len(ops)))
        if not allowed_quota:
            raise RuntimeError(quota_msg)

        env = self.discover()
        pid = self.settings.firebase_project_id
        db = self.settings.firestore_database or "(default)"
        sess = admin_session(self.settings)
        results: list[dict[str, Any]] = []

        def patch_control(sess_arg, project, database, collection, doc_id, fields, *, expected_update_time=None):
            # A validated updateTime is already an atomic Firestore write
            # precondition. Retrieve it only when the caller hasn't read it yet.
            version = expected_update_time
            if version is None:
                _, version = _get_doc_raw_admin(sess_arg, project, database, collection, doc_id)
            if not version:
                raise RuntimeError(f"Required {collection}/{doc_id} control document or update time is missing.")
            _patch_firestore_doc(sess_arg, project, database, collection, doc_id, fields, expected_update_time=version)
            after, _ = _get_doc_raw_admin(sess_arg, project, database, collection, doc_id)
            if after is None or any(after.get(key) != value for key, value in fields.items() if key != "updated_at"):
                raise RuntimeError(f"Could not verify applied update to {collection}/{doc_id}; recovery is required.")

        for op in ops:
            ident = env.identity(op.target)
            _validate_expected_previous(op, ident)
            now_iso = utcnow().isoformat()

            if op.op in (
                "grant_collection_entitlement",
                "revoke_collection_entitlement",
                "grant_document_service_access",
                "revoke_document_service_access",
                "restore_user_entitlements",
            ):
                if ident is None or not ident.uid:
                    raise RuntimeError(f"Firebase user '{op.target}' is not provisioned.")
                cols = list(ident.allowed_collections)
                doc_svc = bool(ident.document_service_invoke)
                disabled = bool(ident.disabled)
                if op.op == "grant_collection_entitlement" and op.collection:
                    cols = sorted({*cols, op.collection})
                elif op.op == "revoke_collection_entitlement" and op.collection:
                    cols = [c for c in cols if c != op.collection]
                elif op.op == "grant_document_service_access":
                    doc_svc = True
                elif op.op == "revoke_document_service_access":
                    doc_svc = False
                elif op.op == "restore_user_entitlements":
                    if op.allowed_collections is not None:
                        cols = list(op.allowed_collections)
                    if op.document_service_invoke is not None:
                        doc_svc = bool(op.document_service_invoke)
                    if op.enabled is not None:
                        disabled = not bool(op.enabled)

                cur_ent, ent_update_time = _get_doc_raw_admin(sess, pid, db, "lab_entitlements", ident.uid)
                if cur_ent is not None and sorted(cur_ent.get("allowed_collections") or []) != sorted(ident.allowed_collections):
                    raise RuntimeError(f"Concurrency drift detected on lab_entitlements/{ident.uid}; rediscover environment.")
                if cur_ent is None or not ent_update_time or bool(cur_ent.get("document_service_invoke", False)) != bool(ident.document_service_invoke):
                    raise RuntimeError(f"Missing or changed lab_entitlements/{ident.uid}; rediscover environment.")

                cur_ctrl = None
                ctrl_update_time = None
                if op.op == "restore_user_entitlements":
                    cur_ctrl, ctrl_update_time = _get_doc_raw_admin(sess, pid, db, "session_controls", ident.uid)
                    if cur_ctrl is None or not ctrl_update_time:
                        raise RuntimeError(f"Missing or changed session_controls/{ident.uid}; rediscover environment.")

                auth_step_done = False
                if op.op == "restore_user_entitlements":
                    set_user_disabled(self.settings, ident.uid, disabled)
                    auth_step_done = True

                try:
                    patch_control(
                        sess,
                        pid,
                        db,
                        "lab_entitlements",
                        ident.uid,
                        {
                            "logical_id": ident.id,
                            "email": ident.email,
                            "allowed_collections": cols,
                            "document_service_invoke": doc_svc,
                            "disabled": disabled,
                            "updated_at": now_iso,
                        },
                        expected_update_time=ent_update_time,
                    )
                    if op.op == "restore_user_entitlements":
                        # Mirror disabled state into session_controls so Document Service & discovery stay in sync.
                        patch_control(
                            sess,
                            pid,
                            db,
                            "session_controls",
                            ident.uid,
                            {
                                "logical_id": ident.id,
                                "disabled": disabled,
                                "min_auth_time": int(cur_ctrl.get("min_auth_time") or 0),
                                "block_elevated_claims": bool(cur_ctrl.get("block_elevated_claims", False)),
                                "updated_at": now_iso,
                            },
                            expected_update_time=ctrl_update_time,
                        )
                except Exception as exc:  # noqa: BLE001
                    if auth_step_done:
                        raise RuntimeError(
                            f"Partial Auth+Firestore failure for {ident.id}: Firebase Auth disabled={disabled} applied, "
                            f"but control document update failed ({exc}). Recovery required."
                        ) from exc
                    raise
                ident.allowed_collections = cols
                ident.document_service_invoke = doc_svc
                ident.disabled = disabled
                record_telemetry_event(
                    {
                        "service_name": "aegistwin.entitlements",
                        "operation": "document_service.entitlement.update"
                        if "document_service" in op.op
                        else "lab_entitlements.update",
                        "actor_identity": "controller",
                        "actor_is_operator": True,
                        "target_identity": ident.id,
                        "target_resources": [ident.id],
                        "entitlement_delta": {
                            "allowed_collections": cols,
                            "document_service_invoke": doc_svc,
                        },
                        "http_status": 200,
                        "outcome": "success",
                        "request_timestamp": now_iso,
                        "response_timestamp": now_iso,
                        "correlation_id": correlation_id,
                        "exercise": exercise,
                        "evidence_source": "admin_config_change",
                        "project_id": pid,
                    }
                )
                results.append(
                    {
                        "op": op.op,
                        "target": op.target,
                        "status": "applied",
                        "detail": f"Updated lab_entitlements/{ident.uid}",
                    }
                )

            elif op.op in ("grant_firebase_claim", "revoke_firebase_claim", "restore_firebase_claims"):
                if ident is None or not ident.uid:
                    raise RuntimeError(f"Firebase user '{op.target}' is not provisioned.")
                claims = dict(ident.custom_claims)
                if op.op == "grant_firebase_claim" and op.claim_key:
                    claims[op.claim_key] = op.claim_value if op.claim_value is not None else op.role
                elif op.op == "revoke_firebase_claim" and op.claim_key:
                    claims.pop(op.claim_key, None)
                elif op.op == "restore_firebase_claims":
                    claims = dict(op.claims or {})

                set_custom_user_claims(self.settings, ident.uid, claims)
                try:
                    patch_control(
                        sess,
                        pid,
                        db,
                        "lab_users",
                        ident.uid,
                        {
                            "logical_id": ident.id,
                            "email": ident.email,
                            "custom_claims": claims,
                            "updated_at": now_iso,
                        },
                    )
                except Exception as exc:  # noqa: BLE001
                    raise RuntimeError(
                        f"Partial Auth+Firestore failure for {ident.id}: Firebase Auth custom claims updated, "
                        f"but lab_users/{ident.uid} mirror update failed ({exc}). Recovery required."
                    ) from exc
                ident.custom_claims = claims
                record_telemetry_event(
                    {
                        "service_name": "identitytoolkit.googleapis.com",
                        "operation": "firebase.auth.setCustomUserClaims",
                        "actor_identity": "controller",
                        "actor_is_operator": True,
                        "target_identity": ident.id,
                        "target_resources": [ident.id],
                        "claims_delta": claims,
                        "http_status": 200,
                        "outcome": "success",
                        "request_timestamp": now_iso,
                        "response_timestamp": now_iso,
                        "correlation_id": correlation_id,
                        "exercise": exercise,
                        "evidence_source": "admin_config_change",
                        "project_id": pid,
                    }
                )
                results.append(
                    {
                        "op": op.op,
                        "target": op.target,
                        "status": "applied",
                        "detail": f"Updated custom claims on Firebase Auth user {ident.email}",
                    }
                )

            elif op.op == "set_firebase_user_enabled":
                if ident is None or not ident.uid:
                    raise RuntimeError(f"Firebase user '{op.target}' is not provisioned.")
                disabled = not bool(op.enabled)
                set_user_disabled(self.settings, ident.uid, disabled)
                try:
                    patch_control(
                        sess,
                        pid,
                        db,
                        "lab_entitlements",
                        ident.uid,
                        {"disabled": disabled, "updated_at": now_iso},
                    )
                    patch_control(
                        sess,
                        pid,
                        db,
                        "session_controls",
                        ident.uid,
                        {
                            "logical_id": ident.id,
                            "disabled": disabled,
                            "min_auth_time": int(ident.session_min_auth_time or 0),
                            "block_elevated_claims": bool(ident.block_elevated_claims),
                            "updated_at": now_iso,
                        },
                    )
                except Exception as exc:  # noqa: BLE001
                    raise RuntimeError(
                        f"Partial Auth+Firestore failure on set_firebase_user_enabled({ident.id}): "
                        f"Firebase Auth disabled={disabled} applied, control doc update failed ({exc})."
                    ) from exc
                ident.disabled = disabled
                results.append(
                    {
                        "op": op.op,
                        "target": op.target,
                        "status": "applied",
                        "detail": f"Set Firebase user {ident.email} disabled={disabled}",
                    }
                )

            elif op.op in ("restrict_firebase_sessions", "clear_session_restrictions"):
                if ident is None or not ident.uid:
                    raise RuntimeError(f"Firebase user '{op.target}' is not provisioned.")
                current_ctrl, ctrl_version = _get_doc_raw_admin(sess, pid, db, "session_controls", ident.uid)
                current_policy, policy_version = _get_doc_raw_admin(sess, pid, db, "lab_configuration", "document_service_policy")
                if (current_ctrl is None or not ctrl_version or current_policy is None or not policy_version
                        or int(current_ctrl.get("min_auth_time") or 0) != int(ident.session_min_auth_time or 0)
                        or bool(current_ctrl.get("block_elevated_claims", False)) != bool(ident.block_elevated_claims)
                        or (current_policy.get("revoked_before_by_uid") or {}) != env.document_service_policy.revoked_before_by_uid):
                    raise RuntimeError("Session controls changed or are incomplete; rediscover before mutation.")
                if op.op == "restrict_firebase_sessions":
                    valid_since = revoke_refresh_tokens(self.settings, ident.uid)
                    min_auth = max(int(ident.session_min_auth_time or 0), int(op.min_auth_time or valid_since))
                    block_elev = bool(op.block_elevated_claims) if op.block_elevated_claims is not None else bool(ident.block_elevated_claims)
                else:
                    min_auth = 0
                    block_elev = False

                patch_control(
                    sess,
                    pid,
                    db,
                    "session_controls",
                    ident.uid,
                    {
                        "logical_id": ident.id,
                        "disabled": bool(ident.disabled),
                        "min_auth_time": min_auth,
                        "block_elevated_claims": block_elev,
                        "updated_at": now_iso,
                    },
                    expected_update_time=ctrl_version,
                )
                # Also mirror into lab_configuration/document_service_policy for local Document Service check
                rev_map = dict(current_policy.get("revoked_before_by_uid") or {})
                if min_auth > 0:
                    rev_map[ident.uid] = min_auth
                else:
                    rev_map.pop(ident.uid, None)
                patch_control(
                    sess,
                    pid,
                    db,
                    "lab_configuration",
                    "document_service_policy",
                    {"revoked_before_by_uid": rev_map, "updated_at": now_iso},
                    expected_update_time=policy_version,
                )
                ident.session_min_auth_time = min_auth
                ident.block_elevated_claims = block_elev
                results.append(
                    {
                        "op": op.op,
                        "target": op.target,
                        "status": "applied",
                        "detail": f"Updated session_controls/{ident.uid} (min_auth_time={min_auth}, block_elevated_claims={block_elev})",
                    }
                )

            elif op.op == "restore_firestore_rules":
                rules_file = REPO_ROOT / "firestore.rules"
                if rules_file.exists():
                    ruleset_name = _deploy_ruleset_from_file(sess, pid, rules_file)
                    detail = f"Verified active Firestore ruleset {ruleset_name}"
                else:
                    results.append({"op": op.op, "target": op.target, "status": "failed", "detail": "firestore.rules not found locally; ruleset was not restored"})
                    break
                results.append({"op": op.op, "target": op.target, "status": "applied", "detail": detail})

            elif op.op == "restore_document_service_policy":
                patch_control(
                    sess,
                    pid,
                    db,
                    "lab_configuration",
                    "document_service_policy",
                    {"revoked_before_by_uid": {}, "updated_at": now_iso},
                )
                results.append(
                    {
                        "op": op.op,
                        "target": op.target,
                        "status": "applied",
                        "detail": "Cleared Document Service session revocation map",
                    }
                )

            else:
                results.append(
                    {"op": op.op, "target": op.target, "status": "failed", "detail": f"Unsupported live operation: {op.op}"}
                )
                break

        return results

    def oracle_check(self, items: list[dict[str, Any]]) -> dict[str, Any]:
        env = self.discover()
        return {"mode": "firebase", "revision": environment_revision(env), "checked": len(items)}
