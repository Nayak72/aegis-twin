"""Offline Firebase Spark fixture adapter."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import threading
from typing import Any

from ..config import Settings
from ..core.changes import apply_ops, environment_revision
from ..core.lab_model import IDENTITY_IDS, LabMap, build_baseline_environment, fixture_lab_map, sample_data, utcnow
from ..core.permissions import ALLOW, UNKNOWN, authorize
from ..core.threat_intelligence import credential_ref
from ..schemas import AuthSession, ChangeOp, Environment

_lock = threading.Lock()


@dataclass
class ProbeResult:
    outcome: str  # ALLOWED | ACCESS_DENIED | USER_DISABLED | SESSION_RESTRICTED | CREDENTIAL_EXPIRED | MISSING_RESOURCE | APPLICATION_ERROR | NO_TEST_CREDENTIALS | UNKNOWN
    detail: str
    response: dict | None = None
    source: str = "fixture-simulated"
    attempts: int = 1
    extra: dict = field(default_factory=dict)


class FixtureLab:
    mode = "fixture"

    def __init__(self, settings: Settings, *, lab: LabMap | None = None):
        self.settings = settings
        self._custom_lab = lab is not None
        self.lab: LabMap = lab or fixture_lab_map(settings.fixture_dir, settings=settings)
        self.state_path: Path = settings.runtime_dir / "fixture_state.json"
        self.baseline_path: Path = settings.fixture_dir / "baseline.json"
        self.digest_path = self.state_path.with_suffix(".baseline-sha256")
        self._retained_sessions: dict[str, AuthSession] = {}

        sig_bytes = (self.baseline_path.read_bytes() if self.baseline_path.exists() else b"v1")
        digest = hashlib.sha256(sig_bytes).hexdigest()
        if not self.state_path.exists() or not self.digest_path.exists() or self.digest_path.read_text(encoding="utf-8").strip() != digest:
            self.reset_state()
        self.digest_path.write_text(digest, encoding="utf-8")

    # ---- state
    def baseline_environment(self) -> Environment:
        return build_baseline_environment(self.lab, mode=self.mode)

    def reset_state(self) -> None:
        self._retained_sessions.clear()
        self._save(self.baseline_environment())

    def _save(self, env: Environment) -> None:
        with _lock:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(json.dumps(env.model_dump(mode="json"), indent=2), encoding="utf-8")

    def _load(self) -> Environment:
        with _lock:
            return Environment(**json.loads(self.state_path.read_text(encoding="utf-8")))

    # ---- adapter interface
    def caller_project(self) -> str:
        return self.lab.project_id

    def allowed_project(self) -> str:
        return self.lab.project_id

    def validate_operator(self) -> dict[str, Any]:
        return {
            "status": "PASS",
            "detail": f"Offline Fixture Firebase Spark mode ({self.lab.project_id})",
            "principal": self.lab.identity_email("controller"),
            "project_id": self.lab.project_id,
            "plan": "spark",
            "billing_enabled": False,
        }

    def discover(self) -> Environment:
        env = self._load()
        env.discovered_at = utcnow()
        return env

    def mint_and_retain_session(self, logical_id: str, target_role: str, *, correlation_id: str | None = None, exercise: str | None = None, run_id: str | None = None, workflow_id: str | None = None) -> dict[str, Any]:
        _ = exercise
        env = self._load()
        ident = env.identity(logical_id)
        now_dt = utcnow()
        auth_ts = int(now_dt.timestamp())
        sess_id = credential_ref(f"fx:{logical_id}:{auth_ts}:{correlation_id or ''}") or "cred:fx-elevated-sess-01"
        claims = dict(ident.custom_claims) if ident else {"role": logical_id, "aegistwin_lab": True, "elevated_role": target_role}
        sess = AuthSession(
            id=sess_id,
            identity_id=logical_id,
            target_role=target_role,
            uid=ident.uid if ident else "",
            email=ident.email if ident else "",
            claims_snapshot=claims,
            auth_time=auth_ts,
            issued_at=now_dt,
            expires_at=now_dt + timedelta(hours=1),
            token_available_in_memory=True,
        )
        self._retained_sessions[sess_id] = sess
        return {
            "session_id": sess_id,
            "uid": sess.uid,
            "email": sess.email,
            "auth_time": auth_ts,
            "expires_at": sess.expires_at.isoformat() if sess.expires_at else None,
            "claims": claims,
        }

    def clear_retained_tokens(self) -> None:
        self._retained_sessions.clear()

    def apply_changes(
        self,
        ops: list[ChangeOp],
        dry_run: bool = False,
        *,
        correlation_id: str | None = None,
        exercise: str | None = None,
    ) -> list[dict[str, Any]]:
        _ = correlation_id, exercise
        if dry_run:
            return [{"op": op.op, "target": op.target, "status": "dry_run", "detail": op.description or op.op} for op in ops]
        env = self._load()
        after = apply_ops(env, ops)
        self._save(after)
        return [{"op": op.op, "target": op.target, "status": "applied", "detail": op.description or op.op} for op in ops]

    def monitoring_health(self, detailed: bool = False) -> dict[str, Any]:
        _ = detailed
        return {
            "status": "HEALTHY",
            "mode": "fixture",
            "source": "fixture_simulation",
            "pubsub_enabled": False,
            "cloud_audit_logs": False,
            "detail": "Offline fixture mode: local Firebase Spark simulation active; zero network requests made.",
        }

    def oracle_check(self, items: list[dict[str, Any]]) -> dict[str, Any]:
        env = self._load()
        return {"mode": "fixture", "revision": environment_revision(env), "checked": len(items)}

    def probe(self, spec: dict[str, Any]) -> ProbeResult:
        env = self._load()
        now_dt = datetime.now(timezone.utc)
        kind = spec.get("kind") or "firestore_get"

        if kind == "retained_token_use":
            sess: AuthSession | None = spec.get("session")
            if sess is None and spec.get("session_id"):
                sess = self._retained_sessions.get(str(spec["session_id"]))
            if sess is None:
                return ProbeResult(outcome="NO_TEST_CREDENTIALS", detail="No retained fixture ID token found in memory.")
            ident = env.identity(sess.identity_id)
            if ident is None:
                return ProbeResult(outcome="UNKNOWN", detail=f"Identity {sess.identity_id} missing from fixture.")
            if ident.disabled:
                return ProbeResult(outcome="USER_DISABLED", detail=f"Fixture user {ident.email} is disabled.")
            col_res = spec.get("resource") or "customer-records"
            doc_id = spec.get("document_id") or "CUST001"
            dec = authorize(env, sess.identity_id, "firestore.documents.get", col_res, object_name=doc_id, now=now_dt, session=sess)
            if dec.decision == ALLOW:
                return ProbeResult(
                    outcome="ALLOWED",
                    detail=f"Fixture retained ID token STILL ALLOWED on {col_res}/{doc_id} ({dec.reason_code}).",
                    response={"http_status": 200, "decision": dec.to_dict()},
                )
            if dec.decision == UNKNOWN:
                return ProbeResult(outcome="UNKNOWN", detail="; ".join(dec.uncertainty_reasons or dec.reasoning))
            return ProbeResult(
                outcome="ACCESS_DENIED",
                detail=f"Fixture Security Rules denied retained ID token ({dec.reason_code}).",
                response={"http_status": 403, "decision": dec.to_dict()},
            )

        principal = spec.get("principal") or "reports"
        ident = env.identity(principal)
        if ident is None:
            return ProbeResult(outcome="UNKNOWN", detail=f"Unknown principal '{principal}'.")
        if ident.disabled:
            return ProbeResult(outcome="USER_DISABLED", detail=f"Fixture user {ident.email} is disabled.")

        if kind == "firestore_get":
            res_id = spec.get("resource") or "sensitive-documents"
            doc_id = spec.get("document_id") or "customer001.json"
            dec = authorize(env, principal, "firestore.documents.get", res_id, object_name=doc_id, now=now_dt)
            if dec.decision == ALLOW:
                return ProbeResult(
                    outcome="ALLOWED",
                    detail=f"Fixture Firestore allowed {principal} GET {res_id}/{doc_id}.",
                    response={"http_status": 200, "decision": dec.to_dict()},
                )
            if dec.decision == UNKNOWN:
                return ProbeResult(outcome="UNKNOWN", detail="; ".join(dec.uncertainty_reasons or dec.reasoning))
            return ProbeResult(
                outcome="ACCESS_DENIED",
                detail=f"Fixture Security Rules denied {principal} GET {res_id}/{doc_id} ({dec.reason_code}).",
                response={"http_status": 403, "decision": dec.to_dict()},
            )

        if kind == "document_service_invoke":
            svc = env.resource(spec.get("resource") or "document-service")
            if svc is None:
                return ProbeResult(outcome="MISSING_RESOURCE", detail="Local Document Service missing from fixture.")
            dec = authorize(env, principal, "document_service.invoke", svc.id, now=now_dt)
            if dec.decision == UNKNOWN:
                return ProbeResult(outcome="UNKNOWN", detail="; ".join(dec.uncertainty_reasons or dec.reasoning))
            if dec.decision != ALLOW:
                return ProbeResult(
                    outcome="ACCESS_DENIED",
                    detail=f"Fixture Document Service denied {principal} ({dec.reason_code}).",
                    response={"http_status": 403, "decision": dec.to_dict()},
                )
            customer_id = spec.get("customer_id") or "CUST001"
            return self._invoke_doc_service_in_process(env, svc.runtime_identity or "document", customer_id, now_dt)

        return ProbeResult(outcome="UNKNOWN", detail=f"Unsupported probe kind '{kind}'.")

    def _invoke_doc_service_in_process(
        self,
        env: Environment,
        runtime_id: str,
        customer_id: str,
        now_dt: datetime,
    ) -> ProbeResult:
        runtime = env.identity(runtime_id)
        if runtime is None or runtime.disabled:
            return ProbeResult(outcome="APPLICATION_ERROR", detail="Document Service runtime identity unavailable.")
        if authorize(env, runtime_id, "firestore.documents.get", "customer-records", object_name=customer_id, now=now_dt).decision != ALLOW:
            return ProbeResult(outcome="APPLICATION_ERROR", detail="Document Service denied reading customer_records.")
        data = sample_data()
        cust = next((c for c in data.get("customers", []) if c["customer_id"] == customer_id), None)
        if cust is None:
            return ProbeResult(outcome="MISSING_RESOURCE", detail=f"Customer {customer_id} missing.")
        doc_key = cust.get("document")
        if doc_key:
            if authorize(env, runtime_id, "firestore.documents.get", "sensitive-documents", object_name=doc_key, now=now_dt).decision != ALLOW:
                return ProbeResult(outcome="APPLICATION_ERROR", detail="Document Service denied reading sensitive_documents.")
        return ProbeResult(
            outcome="ALLOWED",
            detail=f"Fixture Document Service returned {customer_id} via runtime identity {runtime.email}.",
            response={"http_status": 200, "customer_id": customer_id, "document": doc_key},
        )
