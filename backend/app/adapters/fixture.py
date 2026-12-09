"""Fixture-mode adapter: discovery, change execution and verification probes against a local lab state file.

No AWS API calls are made. Probes evaluate the shared permission engine against
the *current* fixture state (and run the real Lambda handler with in-memory
data clients), so verification reflects actual fixture-state changes.
"""
from __future__ import annotations

import hashlib
import importlib.util
import logging
import io
import json
import threading
from dataclasses import dataclass, field
from pathlib import Path

from ..config import REPO_ROOT, Settings
from ..core.changes import apply_ops
from ..core.lab_model import LabMap, fixture_lab_map, sample_data, utcnow
from ..core.permissions import ALLOW, UNKNOWN, authorize, principal_for, trust_allows
from ..schemas import ChangeOp, Environment, RoleSession

_lock = threading.Lock()
log = logging.getLogger("aegistwin.fixture")


@dataclass
class ProbeResult:
    outcome: str  # ALLOWED, ACCESS_DENIED, INVALID_CREDENTIAL, SESSION_EXPIRED, NETWORK_ERROR, THROTTLED,
    #               MISSING_RESOURCE, NO_TEST_CREDENTIALS, INDETERMINATE, FUNCTION_ERROR, UNEXPECTED_ERROR
    detail: str
    response: dict | None = None
    source: str = "fixture-simulated"
    attempts: int = 1
    extra: dict = field(default_factory=dict)


def load_lambda_module():
    spec = importlib.util.spec_from_file_location("aegis_lab_lambda", REPO_ROOT / "lab" / "lambda_function.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _FixtureAccessDenied(Exception):
    pass


class FixtureLab:
    mode = "fixture"

    def __init__(self, settings: Settings):
        self.settings = settings
        self.lab: LabMap = fixture_lab_map(settings.fixture_dir)
        self.state_path: Path = settings.runtime_dir / "fixture_state.json"
        self.baseline_path: Path = settings.fixture_dir / "baseline.json"
        self.designated_keys = json.loads(self.baseline_path.read_text(encoding="utf-8"))["lab"]["designated_keys"]
        self.digest_path = self.state_path.with_suffix(".baseline-sha256")
        digest = hashlib.sha256(self.baseline_path.read_bytes()).hexdigest()
        if not self.state_path.exists():
            self.reset_state()
        elif not self.digest_path.exists() or self.digest_path.read_text().strip() != digest:
            # The fixture baseline changed (e.g. regenerated fixtures). Rebuild the simulated lab state so it matches,
            # keeping the previous state for inspection. Resource configuration is not otherwise reset-able.
            backup = self.state_path.with_suffix(".previous.json")
            backup.write_bytes(self.state_path.read_bytes())
            log.warning("fixture baseline changed; simulated lab state rebuilt (previous state saved to %s)", backup.name)
            self.reset_state()
        self.digest_path.write_text(digest)

    # ---- state --------------------------------------------------------------------------
    def baseline_environment(self) -> Environment:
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

    # ---- adapter interface ---------------------------------------------------------------
    def caller_account(self) -> str:
        return self.lab.account_id

    def allowed_account(self) -> str:
        return self.lab.account_id

    def discover(self) -> Environment:
        env = self._load()
        env.mode = "fixture"
        env.discovered_at = utcnow()
        return env

    def apply_changes(self, ops: list[ChangeOp], dry_run: bool = False) -> list[dict]:
        results = []
        env = self._load()
        for op in ops:
            try:
                env = apply_ops(env, [op])
                results.append({"op": op.op, "target": op.target, "policy_name": op.policy_name, "status": "applied"})
            except Exception as exc:  # pragma: no cover - defensive
                results.append({"op": op.op, "target": op.target, "policy_name": op.policy_name, "status": "failed", "error": str(exc)})
                break
        self._save(env)
        return results

    # ---- monitoring / oracle ---------------------------------------------------------------
    def monitoring_health(self) -> dict:
        return {"mode": "fixture", "status": "NOT_APPLICABLE", "checks": [], "identity_checks": [], "identity_status": "NOT_APPLICABLE",
                "note": "Fixture mode replays recorded events; there is no live trail, rule or queue to check."}

    def oracle_check(self, items: list[dict]) -> dict:
        return {"available": False, "reason": "The AWS IAM policy simulator is only available in AWS mode.", "results": []}

    # ---- verification probes -------------------------------------------------------------
    def probe(self, spec: dict) -> ProbeResult:
        env = self._load()
        session: RoleSession | None = spec.get("session")
        if session is not None:
            if not session.active_at(utcnow()):
                return ProbeResult("SESSION_EXPIRED", "known role session has expired")
            role = env.identity(session.role_id)
            principal = principal_for(role, {"token_issue_time": session.issued_at}, env=env, session=session)
        else:
            ident = env.identity(spec["principal"])
            if ident is None:
                return ProbeResult("NO_TEST_CREDENTIALS", f"no controlled test identity {spec['principal']}")
            if ident.type == "IAM_USER" and not ident.credential_active:
                return ProbeResult("INVALID_CREDENTIAL", "designated access key is inactive (credential rejected)")
            principal = principal_for(ident, env=env)
        principal_arn = principal.arn

        def decide(action: str, arn: str, resource=None) -> str:
            return authorize(principal, action, arn, resource.resource_policy if resource else None,
                             account_id=env.account_id, resource_tags=resource.tags if resource else None).result

        kind = spec["kind"]
        if kind == "s3_get":
            res = env.resource(spec["resource"])
            if res is None or spec["key"] not in res.objects:
                return ProbeResult("MISSING_RESOURCE", "object not found")
            result = decide("s3:GetObject", f"{res.arn}/{spec['key']}", res)
            if result == ALLOW:
                data = sample_data()
                body = data["sensitive_documents"].get(spec["key"]) or data["report_files"].get(spec["key"])
                return ProbeResult("ALLOWED", f"GetObject {spec['key']} succeeded", {"bytes": len(json.dumps(body))})
        elif kind == "ddb_get":
            res = env.resource(spec["resource"])
            result = decide("dynamodb:GetItem", res.arn, res)
            if result == ALLOW:
                return ProbeResult("ALLOWED", "GetItem succeeded", {"customer_id": spec.get("customer_id", "CUST001")})
        elif kind == "assume_role":
            role = env.identity(spec["role"])
            result = decide("sts:AssumeRole", role.arn)
            if result == ALLOW:
                trust = trust_allows(role, principal_arn, env.account_id, principal.context)
                result = trust if trust in (ALLOW, UNKNOWN) else "DENY"
            if result == ALLOW:
                return ProbeResult("ALLOWED", f"AssumeRole {role.name} succeeded (no session retained)")
        elif kind == "invoke":
            fn = env.resource("aegis-document-service")
            result = decide("lambda:InvokeFunction", fn.arn, fn)
            if result == ALLOW:
                return self._run_lambda(env, spec.get("customer_id", "CUST001"))
        else:
            return ProbeResult("UNEXPECTED_ERROR", f"unsupported probe kind {kind}")
        if result == UNKNOWN:
            return ProbeResult("INDETERMINATE", "authorization outcome outside supported model")
        return ProbeResult("ACCESS_DENIED", "AccessDenied (explicit or implicit deny)")

    def _run_lambda(self, env: Environment, customer_id: str) -> ProbeResult:
        """Run the real lab Lambda handler with in-memory clients bound to the execution role's permissions."""
        role = principal_for(env.identity("lab-lambda-role"), env=env)
        table = env.resource("aegis-customers")
        bucket = env.resource("aegis-sensitive-data")
        data = sample_data()

        class _Dynamo:
            def get_item(self, TableName, Key):
                if authorize(role, "dynamodb:GetItem", table.arn, table.resource_policy, account_id=env.account_id).result != ALLOW:
                    raise _FixtureAccessDenied("lambda role denied dynamodb:GetItem")
                cid = Key["customer_id"]["S"]
                rec = next((c for c in data["customers"] if c["customer_id"] == cid), None)
                if rec is None:
                    return {}
                return {"Item": {k: ({"NULL": True} if v is None else {"S": str(v)}) for k, v in rec.items()}}

        class _S3:
            def get_object(self, Bucket, Key):
                if authorize(role, "s3:GetObject", f"{bucket.arn}/{Key}", bucket.resource_policy, account_id=env.account_id).result != ALLOW:
                    raise _FixtureAccessDenied("lambda role denied s3:GetObject")
                return {"Body": io.BytesIO(json.dumps(data["sensitive_documents"][Key]).encode())}

        import os
        mod = load_lambda_module()
        old = {k: os.environ.get(k) for k in ("TABLE_NAME", "DOCUMENT_BUCKET")}
        os.environ["TABLE_NAME"], os.environ["DOCUMENT_BUCKET"] = table.name, bucket.name
        try:
            payload = mod.lambda_handler({"customer_id": customer_id}, None, dynamodb=_Dynamo(), s3=_S3())
        except _FixtureAccessDenied as exc:
            return ProbeResult("FUNCTION_ERROR", f"Lambda invoked but failed: {exc}", {"FunctionError": "Unhandled"})
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        if not payload.get("success"):
            return ProbeResult("FUNCTION_ERROR", f"Lambda returned error: {payload.get('error')}", payload)
        return ProbeResult("ALLOWED", "Invoke succeeded and returned customer data", {
            "success": True, "customer_id": payload["customer_id"], "has_record": bool(payload.get("customer_record")),
            "has_document": payload.get("document") is not None})
