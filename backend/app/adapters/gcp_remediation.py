"""GCP Live Laboratory Adapter: discovery, etag-protected IAM mutations, Policy Troubleshooter oracle, verification."""
from __future__ import annotations

import base64
import logging
from typing import Any

from ..config import Settings
from ..core.lab_model import LabMap, gcp_lab_map
from ..schemas import ChangeOp, Environment
from .gcp_auth import build_client_bundle, check_test_identity_binding, controller_credentials, validate_operator
from .gcp_discovery import discover_environment
from .gcp_events import monitoring_health
from .gcp_verification import run_probe

log = logging.getLogger("aegistwin.gcp.remediation")

POLICY_TROUBLESHOOTER_URL = "https://policytroubleshooter.googleapis.com/v1/iam:troubleshoot"


def _encode_etag(raw: bytes | str | None) -> str:
    if isinstance(raw, bytes):
        return base64.b64encode(raw).decode("ascii") if raw else ""
    return str(raw or "")


def _decode_etag(etag: str | None) -> bytes | None:
    if not etag:
        return None
    try:
        return base64.b64decode(etag.encode("ascii"))
    except Exception:  # noqa: BLE001
        return etag.encode("utf-8")


def _binding_key(b) -> tuple[str, str]:
    c = getattr(b, "condition", None)
    expr = str(getattr(c, "expression", "") or "") if c else ""
    return str(b.role), expr


def _mutate_proto_bindings(policy, op: ChangeOp, managed_members: set[str]) -> tuple[bool, str]:
    """Surgical read-modify-write on IAM protobuf Policy (preserves unrelated/system-managed bindings & auditConfigs)."""
    from google.iam.v1 import policy_pb2

    bindings = list(policy.bindings)
    if op.op == "add_iam_binding_member":
        assert op.role and op.member
        found = False
        for b in bindings:
            if b.role == op.role and not getattr(getattr(b, "condition", None), "expression", ""):
                if op.member not in b.members:
                    b.members.append(op.member)
                found = True
                break
        if not found:
            bindings.append(policy_pb2.Binding(role=op.role, members=[op.member]))
        del policy.bindings[:]
        policy.bindings.extend(bindings)
        return True, f"added {op.member} to {op.role}"

    if op.op == "remove_iam_binding_member":
        assert op.role and op.member
        new_bindings = []
        changed = False
        for b in bindings:
            condition = getattr(b, "condition", None)
            actual_condition = (str(getattr(condition, "expression", "") or ""), str(getattr(condition, "title", "") or ""), str(getattr(condition, "description", "") or ""))
            desired_condition = (op.condition.expression, op.condition.title, op.condition.description) if op.condition else ("", "", "")
            if b.role == op.role and actual_condition == desired_condition and op.member in b.members:
                rem = [m for m in b.members if m != op.member]
                changed = True
                if rem:
                    b.members[:] = rem
                    new_bindings.append(b)
            else:
                new_bindings.append(b)
        if changed:
            del policy.bindings[:]
            policy.bindings.extend(new_bindings)
        return True, f"removed {op.member} from {op.role}" if changed else f"{op.member} already absent from {op.role}"

    if op.op == "restore_iam_policy_bindings":
        # Keep all unrelated/system/conditional bindings untouched; reset only managed scenario SAs.
        kept = []
        for b in bindings:
            cond = getattr(getattr(b, "condition", None), "expression", "")
            if cond:
                kept.append(b)
                continue
            non_managed = [m for m in b.members if m not in managed_members]
            if non_managed:
                kept.append(policy_pb2.Binding(role=b.role, members=non_managed))
        for db in (op.bindings or []):
            target = next((k for k in kept if k.role == db.role and not getattr(getattr(k, "condition", None), "expression", "")), None)
            if target is not None:
                for m in db.members:
                    if m not in target.members:
                        target.members.append(m)
            else:
                kept.append(policy_pb2.Binding(role=db.role, members=list(db.members)))
        del policy.bindings[:]
        policy.bindings.extend(kept)
        return True, f"surgically restored {len(op.bindings or [])} approved lab binding(s)"

    raise ValueError(f"Unsupported binding mutation '{op.op}'")


class GcpLab:
    mode = "gcp"

    def __init__(self, settings: Settings):
        self.settings = settings
        self.lab: LabMap = gcp_lab_map(settings)
        self.impersonation_credentials: dict[str, dict[str, Any]] = {}
        self._creds_cache = None

    def _creds(self):
        creds, _, _, _, _ = controller_credentials(self.settings)
        self._creds_cache = creds
        return creds

    def allowed_project(self) -> str:
        return self.settings.gcp_project_id

    def caller_project(self) -> str:
        val = validate_operator(self.settings, self.lab)
        return str(val.get("project_id") or "")

    def validate_operator(self) -> dict[str, Any]:
        return validate_operator(self.settings, self.lab)

    def discover(self) -> Environment:
        return discover_environment(self.settings, self.lab)

    def test_identity_binding(self, principal: str, *, refresh: bool = False) -> dict[str, Any]:
        return check_test_identity_binding(self.settings, self.lab, principal)

    def test_client_bundle(self, logical_id: str) -> dict[str, Any] | None:
        if logical_id not in self.lab.names and logical_id not in {"reports", "document-caller"}:
            return None
        return build_client_bundle(self.settings, self.lab.sa_email(logical_id), base_creds=self._creds())

    def subscriber_client(self):
        from google.cloud import pubsub_v1

        return pubsub_v1.SubscriberClient(credentials=self._creds())

    def subscription_path(self) -> str:
        sub = self.settings.pubsub_subscription
        if sub.startswith("projects/"):
            return sub
        return f"projects/{self.settings.gcp_project_id}/subscriptions/{sub}"

    def logging_client(self):
        from google.cloud import logging_v2

        return logging_v2.Client(project=self.settings.gcp_project_id, credentials=self._creds())

    def monitoring_health(self, detailed: bool = False) -> dict[str, Any]:
        return monitoring_health(
            self.settings,
            creds=self._creds(),
            logging_client=self.logging_client(),
            subscriber_client=self.subscriber_client(),
            subscription_path=self.subscription_path(),
            detailed=detailed,
        )

    def probe(self, spec: dict[str, Any]) -> dict[str, Any]:
        return run_probe(self, spec)

    def apply_changes(self, ops: list[ChangeOp], dry_run: bool = False) -> list[dict[str, Any]]:
        """Execute validated GCP IAM & service account changes with read-modify-write and etag concurrency control."""
        if dry_run:
            return [
                {"op": o.op, "target": o.target, "target_type": o.target_type, "status": "dry_run", "detail": f"Dry run preview of {o.op}"}
                for o in ops
            ]

        from google.cloud import iam_admin_v1, resourcemanager_v3, run_v2, storage
        from google.iam.v1 import iam_policy_pb2, options_pb2

        pid = self.settings.gcp_project_id
        creds = self._creds()
        iam_admin = iam_admin_v1.IAMClient(credentials=creds)
        rm = resourcemanager_v3.ProjectsClient(credentials=creds)
        gcs = storage.Client(project=pid, credentials=creds)
        run_client = run_v2.ServicesClient(credentials=creds)
        managed_members = {self.lab.member(lid) for lid in ("reports", "document", "analytics", "document-caller")}
        results: list[dict[str, Any]] = []
        # The operator approved the original snapshot etag. Subsequent writes to
        # the same policy may advance it, but only to an etag returned by our own
        # immediately preceding successful write. Any outside change must stop.
        written_etags: dict[tuple[str, str], tuple[str, str]] = {}

        def check_etag(op: ChangeOp, current: str) -> str | None:
            key = (op.target_type, op.target)
            if not current:
                return "Current IAM policy etag unavailable"
            if key in written_etags:
                original, previous = written_etags[key]
                if (op.expected_etag and op.expected_etag != original) or not previous or current != previous:
                    return "IAM policy etag changed since the last approved write"
            elif op.expected_etag and op.expected_etag != current:
                return "IAM policy etag differs from the approved snapshot"
            return None

        def record_etag(op: ChangeOp, prior: str, updated) -> None:
            key = (op.target_type, op.target)
            original = written_etags[key][0] if key in written_etags else prior
            written_etags[key] = (original, _encode_etag(getattr(updated, "etag", None)))

        for op in ops:
            try:
                if op.condition is not None:
                    raise ValueError("Conditional IAM binding mutations are not supported by the live adapter")
                if op.op == "set_service_account_enabled":
                    if op.target in {"controller", "document"}:
                        results.append({"op": op.op, "target": op.target, "status": "failed", "detail": f"Protected service account {op.target} cannot be modified"})
                        break
                    sa_email = self.lab.sa_email(op.target)
                    sa_name = f"projects/{pid}/serviceAccounts/{sa_email}"
                    if op.enabled:
                        iam_admin.enable_service_account(name=sa_name)
                    else:
                        iam_admin.disable_service_account(name=sa_name)
                    results.append({"op": op.op, "target": op.target, "status": "applied", "detail": f"Service account {sa_email} enabled={op.enabled}"})
                    continue

                if op.op in ("put_deny_policy_rule", "delete_deny_policy_rule"):
                    results.append({"op": op.op, "target": op.target, "status": "failed", "detail": "IAM Deny Policy mutation is optional and unsupported on current lab permissions"})
                    break

                # Read-modify-write IAM bindings with etag optimistic concurrency check
                if op.target_type == "bucket":
                    bname = self.lab.names.get(op.target, op.target)
                    bucket = gcs.get_bucket(bname)
                    pol = bucket.get_iam_policy(requested_policy_version=3)
                    cur_etag = _encode_etag(getattr(pol, "etag", None))
                    conflict = check_etag(op, cur_etag)
                    if conflict:
                        results.append({"op": op.op, "target": op.target, "status": "conflict", "detail": conflict})
                        break
                    pol.version = 3
                    if op.op == "add_iam_binding_member":
                        existing = next((b for b in pol.bindings if b["role"] == op.role and not b.get("condition")), None)
                        if existing:
                            existing["members"].add(op.member)
                        else:
                            pol.bindings.append({"role": op.role, "members": {op.member}})
                    elif op.op == "remove_iam_binding_member":
                        for b in list(pol.bindings):
                            condition = b.get("condition") or None
                            desired = op.condition.model_dump(exclude_none=True) if op.condition else None
                            if b["role"] == op.role and condition == desired and op.member in b["members"]:
                                b["members"].discard(op.member)
                        pol.bindings = [b for b in pol.bindings if b["members"]]
                    elif op.op == "restore_iam_policy_bindings":
                        kept = []
                        for b in list(pol.bindings):
                            if b.get("condition"):
                                kept.append(b)
                                continue
                            non_managed = {m for m in b.get("members", set()) if m not in managed_members}
                            if non_managed:
                                kept.append({"role": b["role"], "members": non_managed})
                        for db in (op.bindings or []):
                            target = next((k for k in kept if k["role"] == db.role and not k.get("condition")), None)
                            if target is not None:
                                target["members"].update(db.members)
                            else:
                                kept.append({"role": db.role, "members": set(db.members)})
                        pol.bindings = kept
                    updated = bucket.set_iam_policy(pol)
                    record_etag(op, cur_etag, updated)
                    results.append({"op": op.op, "target": op.target, "status": "applied", "detail": f"Updated GCS bucket {bname} IAM policy"})

                elif op.target_type == "service_account":
                    sa_email = self.lab.sa_email(op.target)
                    sa_res = f"projects/{pid}/serviceAccounts/{sa_email}"
                    pol = iam_admin.get_iam_policy(
                        request=iam_policy_pb2.GetIamPolicyRequest(resource=sa_res, options=options_pb2.GetPolicyOptions(requested_policy_version=3))
                    )
                    cur_etag = _encode_etag(pol.etag)
                    conflict = check_etag(op, cur_etag)
                    if conflict:
                        results.append({"op": op.op, "target": op.target, "status": "conflict", "detail": conflict})
                        break
                    pol.version = 3
                    _, detail = _mutate_proto_bindings(pol, op, managed_members)
                    updated = iam_admin.set_iam_policy(request=iam_policy_pb2.SetIamPolicyRequest(resource=sa_res, policy=pol))
                    record_etag(op, cur_etag, updated)
                    results.append({"op": op.op, "target": op.target, "status": "applied", "detail": f"{sa_email}: {detail}"})

                elif op.target_type == "cloud_run":
                    svc_name = self.lab.names.get("document-service", op.target)
                    svc_res = f"projects/{pid}/locations/{self.settings.gcp_region}/services/{svc_name}"
                    pol = run_client.get_iam_policy(
                        request=iam_policy_pb2.GetIamPolicyRequest(resource=svc_res, options=options_pb2.GetPolicyOptions(requested_policy_version=3))
                    )
                    cur_etag = _encode_etag(pol.etag)
                    conflict = check_etag(op, cur_etag)
                    if conflict:
                        results.append({"op": op.op, "target": op.target, "status": "conflict", "detail": conflict})
                        break
                    pol.version = 3
                    _, detail = _mutate_proto_bindings(pol, op, managed_members)
                    updated = run_client.set_iam_policy(request=iam_policy_pb2.SetIamPolicyRequest(resource=svc_res, policy=pol))
                    record_etag(op, cur_etag, updated)
                    results.append({"op": op.op, "target": op.target, "status": "applied", "detail": f"{svc_name}: {detail}"})

                elif op.target_type == "project":
                    res_name = f"projects/{pid}"
                    pol = rm.get_iam_policy(
                        request=iam_policy_pb2.GetIamPolicyRequest(resource=res_name, options=options_pb2.GetPolicyOptions(requested_policy_version=3))
                    )
                    cur_etag = _encode_etag(pol.etag)
                    conflict = check_etag(op, cur_etag)
                    if conflict:
                        results.append({"op": op.op, "target": op.target, "status": "conflict", "detail": conflict})
                        break
                    pol.version = 3
                    _, detail = _mutate_proto_bindings(pol, op, managed_members)
                    updated = rm.set_iam_policy(request=iam_policy_pb2.SetIamPolicyRequest(resource=res_name, policy=pol))
                    record_etag(op, cur_etag, updated)
                    results.append({"op": op.op, "target": op.target, "status": "applied", "detail": f"project {pid}: {detail}"})

                else:
                    results.append({"op": op.op, "target": op.target, "status": "failed", "detail": f"Unsupported target_type '{op.target_type}'"})
                    break
            except Exception as exc:  # noqa: BLE001
                log.warning("GCP mutation failed op=%s target=%s: %s", op.op, op.target, type(exc).__name__)
                results.append({"op": op.op, "target": op.target, "status": "failed", "detail": f"{type(exc).__name__}: {str(exc)[:200]}"})
                break
        # The workflow verifies one result against each approved operation,
        # including its role and member. Preserve those fields for both success
        # and failure so a real mutation is not mistaken for an unmatched one.
        for op, result in zip(ops, results):
            result.setdefault("role", op.role)
            result.setdefault("member", op.member)
        return results

    def oracle_check(self, items: list[dict[str, Any]]) -> dict[str, Any]:
        """Supplementary check against GCP Policy Troubleshooter REST API (never a simulation engine)."""
        from google.auth.transport.requests import AuthorizedSession

        session = AuthorizedSession(self._creds())
        checked: list[dict[str, Any]] = []
        agreements = 0
        compared = 0
        for item in items[:25]:  # bound quota / latency
            body = {
                "accessTuple": {
                    "principal": item["principal_email"],
                    "fullResourceName": item["resource_name"],
                    "permission": item["permission"],
                }
            }
            try:
                resp = session.post(POLICY_TROUBLESHOOTER_URL, json=body, timeout=8.0)
                if resp.status_code != 200:
                    checked.append({**item, "oracle_decision": "UNKNOWN", "detail": f"HTTP {resp.status_code}"})
                    continue
                access = (resp.json() or {}).get("access", "UNKNOWN")
                mapped = "ALLOW" if access == "GRANTED" else ("DENY" if access == "NOT_GRANTED" else "UNKNOWN")
                agreed = mapped == item.get("aegis")
                if mapped != "UNKNOWN":
                    compared += 1
                    if agreed:
                        agreements += 1
                checked.append({**item, "oracle_decision": mapped, "agrees": agreed})
            except Exception as exc:  # noqa: BLE001
                checked.append({**item, "oracle_decision": "UNKNOWN", "detail": type(exc).__name__})
        return {
            "available": True,
            "results": checked,
            "agreement": round(agreements / compared, 3) if compared else None,
        }
