"""Offline Fixture-mode GCP laboratory adapter.

Zero GCP SDK clients or network calls are initialized here. Probes evaluate the local
GCP IAM evaluator against fixture_state.json and invoke lab/document_service/main.py
in-process via dependency injection bound to the runtime service account permissions.
"""
from __future__ import annotations

import hashlib
import json
import logging
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

from fastapi.testclient import TestClient

from ..config import REPO_ROOT, Settings

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lab.document_service.main import create_app as create_doc_service_app
from ..core.changes import apply_ops
from ..core.lab_model import LabMap, build_baseline_environment, fixture_lab_map, sample_data, utcnow
from ..core.permissions import ALLOW, UNKNOWN, authorize
from ..schemas import ChangeOp, Environment, ImpersonationSession

_lock = threading.Lock()
log = logging.getLogger("aegistwin.fixture")


@dataclass
class ProbeResult:
    outcome: str  # ALLOWED | ACCESS_DENIED | SA_DISABLED | CREDENTIAL_EXPIRED | MISSING_RESOURCE | APPLICATION_ERROR | NO_TEST_CREDENTIALS | UNKNOWN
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
        self.lab: LabMap = lab or fixture_lab_map(settings.fixture_dir)
        self.state_path: Path = settings.runtime_dir / "fixture_state.json"
        self.baseline_path: Path = settings.fixture_dir / "baseline.json"
        self.digest_path = self.state_path.with_suffix(".baseline-sha256")
        digest = hashlib.sha256(self.baseline_path.read_bytes()).hexdigest()
        if not self.state_path.exists():
            self.reset_state()
        elif not self.digest_path.exists() or self.digest_path.read_text(encoding="utf-8").strip() != digest:
            backup = self.state_path.with_suffix(".previous.json")
            backup.write_bytes(self.state_path.read_bytes())
            log.warning("fixture baseline changed; simulated GCP lab state rebuilt (previous state saved to %s)", backup.name)
            self.reset_state()
        self.digest_path.write_text(digest, encoding="utf-8")

    # ---- state
    def baseline_environment(self) -> Environment:
        if self._custom_lab:
            return build_baseline_environment(self.lab, mode=self.mode)
        return Environment(**json.loads(self.baseline_path.read_text(encoding="utf-8"))["environment"])

    def reset_state(self) -> None:
        self._save(self.baseline_environment())

    def _save(self, env: Environment) -> None:
        with _lock:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(env.model_dump_json(indent=2), encoding="utf-8")
            tmp.replace(self.state_path)

    def _load(self) -> Environment:
        with _lock:
            return Environment(**json.loads(self.state_path.read_text(encoding="utf-8")))

    # ---- adapter interface
    def caller_project(self) -> str:
        return self.lab.project_id

    def allowed_project(self) -> str:
        return self.lab.project_id

    def caller_account(self) -> str:
        return self.lab.project_id

    def allowed_account(self) -> str:
        return self.lab.project_id

    def discover(self) -> Environment:
        env = self._load()
        env.mode = "fixture"
        env.environment_id = "fixture:local"
        env.discovered_at = utcnow()
        return env

    def apply_changes(self, ops: list[ChangeOp], dry_run: bool = False) -> list[dict]:
        results = []
        env = self._load()
        for op in ops:
            try:
                env = apply_ops(env, [op])
                results.append(
                    {
                        "op": op.op,
                        "target": op.target,
                        "target_type": op.target_type,
                        "role": op.role,
                        "member": op.member,
                        "status": "applied",
                    }
                )
            except Exception as exc:  # pragma: no cover - defensive
                results.append(
                    {
                        "op": op.op,
                        "target": op.target,
                        "role": op.role,
                        "member": op.member,
                        "status": "failed",
                        "error": str(exc),
                    }
                )
                break
        self._save(env)
        return results

    def monitoring_health(self) -> dict:
        return {
            "mode": "fixture",
            "status": "NOT_APPLICABLE",
            "checks": [],
            "identity_checks": [],
            "identity_status": "NOT_APPLICABLE",
            "note": "Fixture mode replays recorded Cloud Logging events offline; no live Cloud Logging sink or Pub/Sub subscriber.",
        }

    def oracle_check(self, items: list[dict]) -> dict:
        return {
            "available": False,
            "reason": "GCP Policy Troubleshooter is supplementary in Live GCP mode only.",
            "results": [],
        }

    # ---- independent verification probes
    def probe(self, spec: dict) -> ProbeResult:
        env = self._load()
        session: ImpersonationSession | None = spec.get("session")
        kind = spec["kind"]

        if kind == "impersonation_token_use" or session is not None:
            if session is None:
                return ProbeResult("NO_TEST_CREDENTIALS", "original impersonation token metadata missing")
            target_sa = env.identity(session.target_service_account)
            if target_sa is None:
                return ProbeResult("MISSING_RESOURCE", f"target SA {session.target_service_account} missing")
            if target_sa.disabled:
                return ProbeResult("SA_DISABLED", f"Target service account {target_sa.email} is disabled; token rejected")
            if not session.active_at(utcnow()):
                return ProbeResult("CREDENTIAL_EXPIRED", "short-lived impersonated token expired naturally")
            principal_id = target_sa.id
        else:
            ident = env.identity(spec["principal"])
            if ident is None:
                return ProbeResult("NO_TEST_CREDENTIALS", f"controlled service account {spec['principal']} missing")
            if ident.disabled:
                return ProbeResult("SA_DISABLED", f"Service account {ident.email} is disabled")
            principal_id = ident.id

        if kind == "gcs_get":
            res = env.resource(spec["resource"])
            obj = spec.get("object_name") or spec.get("key")
            if res is None or (obj and obj not in res.objects):
                return ProbeResult("MISSING_RESOURCE", "GCS object not found")
            dec = authorize(env, principal_id, "storage.objects.get", res.id, object_name=obj)
            if dec.decision == ALLOW:
                data = sample_data()
                body = data["sensitive_documents"].get(obj) or data["report_files"].get(obj)
                return ProbeResult("ALLOWED", f"storage.objects.get {obj} succeeded", {"bytes": len(json.dumps(body))})
            return ProbeResult("UNKNOWN" if dec.decision == UNKNOWN else "ACCESS_DENIED", f"IAM decision {dec.reason_code}")

        if kind in ("firestore_get", "impersonation_token_use"):
            res = env.resource(spec["resource"])
            if res is None:
                return ProbeResult("MISSING_RESOURCE", "Firestore database not found")
            dec = authorize(env, principal_id, "datastore.entities.get", res.id)
            if dec.decision == ALLOW:
                return ProbeResult("ALLOWED", f"datastore.entities.get succeeded as {principal_id}", {"customer_id": spec.get("customer_id", "CUST001")})
            return ProbeResult("UNKNOWN" if dec.decision == UNKNOWN else "ACCESS_DENIED", f"IAM decision {dec.reason_code}")

        if kind == "impersonate_sa":
            target_sa = env.identity(spec["target_sa"])
            if target_sa is None:
                return ProbeResult("MISSING_RESOURCE", f"target SA {spec['target_sa']} not found")
            dec = authorize(env, principal_id, "iam.serviceAccounts.getAccessToken", target_identity_id=target_sa.id)
            if dec.decision == ALLOW:
                return ProbeResult("ALLOWED", f"GenerateAccessToken on {target_sa.email} allowed (no token retained)")
            if target_sa.disabled:
                return ProbeResult("SA_DISABLED", f"Target SA {target_sa.email} disabled")
            return ProbeResult("UNKNOWN" if dec.decision == UNKNOWN else "ACCESS_DENIED", f"IAM decision {dec.reason_code}")

        if kind == "cloud_run_invoke":
            svc = env.resource(spec.get("resource") or "document-service")
            if svc is None:
                return ProbeResult("MISSING_RESOURCE", "Cloud Run document-service missing")
            dec = authorize(env, principal_id, "run.routes.invoke", svc.id)
            if dec.decision == ALLOW:
                return self._invoke_doc_service_in_process(env, svc.runtime_service_account or "document", spec.get("customer_id", "CUST001"))
            return ProbeResult("UNKNOWN" if dec.decision == UNKNOWN else "ACCESS_DENIED", f"Cloud Run IAM invoker denied ({dec.reason_code})")

        return ProbeResult("UNKNOWN", f"unsupported probe kind {kind}")

    def _invoke_doc_service_in_process(self, env: Environment, runtime_sa_id: str, customer_id: str) -> ProbeResult:
        """Invoke the real Document Service FastAPI handler in-process with injected permission-checked store."""
        data = sample_data()

        class _FixtureDocBackend:
            def get_customer(self, cid: str):
                dec = authorize(env, runtime_sa_id, "datastore.entities.get", "firestore-db")
                if dec.decision != ALLOW:
                    raise PermissionError(f"runtime SA denied Firestore read ({dec.reason_code})")
                return next((c for c in data["customers"] if c["customer_id"] == cid), None)

            def get_document(self, key: str):
                dec = authorize(env, runtime_sa_id, "storage.objects.get", "sensitive-bucket", object_name=key)
                if dec.decision != ALLOW:
                    raise PermissionError(f"runtime SA denied GCS object read ({dec.reason_code})")
                return data["sensitive_documents"].get(key)

        client = TestClient(create_doc_service_app(backend=_FixtureDocBackend()))
        resp = client.post("/process", json={"customer_id": customer_id, "correlation_id": "fixture-probe"})
        if resp.status_code == 403:
            return ProbeResult("APPLICATION_ERROR", f"Cloud Run invoked but downstream runtime access failed: {resp.text}")
        if resp.status_code != 200:
            return ProbeResult("APPLICATION_ERROR", f"Document Service returned HTTP {resp.status_code}: {resp.text}")
        payload = resp.json()
        return ProbeResult(
            "ALLOWED",
            "Authenticated Cloud Run invoke returned validated synthetic customer payload",
            {
                "status": "ok",
                "customer_id": payload.get("customer_id"),
                "has_record": bool(payload.get("record")),
                "has_document": payload.get("document") is not None,
            },
        )
