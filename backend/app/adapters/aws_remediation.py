"""AWS-mode adapter: account check, discovery, predefined remediation and live verification probes."""
from __future__ import annotations

import json
import sys

from botocore.exceptions import BotoCoreError, ClientError

from ..config import REPO_ROOT, Settings
from ..core.lab_model import LabMap, aws_lab_map, build_baseline_environment
from ..schemas import ChangeOp, Environment
from .aws_discovery import AwsDiscovery
from .fixture import ProbeResult

if str(REPO_ROOT / "lab") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "lab"))
import service_checks  # noqa: E402  (lab/service_checks.py)


def make_session(profile: str | None, region: str, **kwargs):
    import boto3

    return boto3.Session(profile_name=profile, region_name=region, **kwargs) if profile else boto3.Session(region_name=region, **kwargs)


class AwsLab:
    mode = "aws"

    def __init__(self, settings: Settings, session=None, test_sessions: dict | None = None):
        self.settings = settings
        self.lab: LabMap = aws_lab_map(settings)
        self.session = session or make_session(settings.aws_profile, settings.aws_region)
        self._test_sessions = test_sessions  # injected in tests
        self.role_sessions: dict[str, object] = {}  # credential_ref -> boto3.Session (memory only, never persisted)
        self.designated_keys = dict(settings.designated_keys)

    # ---- identity / discovery ------------------------------------------------------------
    def caller_account(self) -> str:
        return self.session.client("sts").get_caller_identity()["Account"]

    def allowed_account(self) -> str:
        return self.settings.allowed_account_id

    def discover(self) -> Environment:
        return AwsDiscovery(self.session, self.lab, self.designated_keys).discover()

    def baseline_environment(self) -> Environment:
        return build_baseline_environment(self.lab, self.designated_keys, "aws")

    # ---- remediation ---------------------------------------------------------------------
    def apply_changes(self, ops: list[ChangeOp], dry_run: bool = True) -> list[dict]:
        """Execute predefined ops in order; stops at the first failure (partial completion is reported)."""
        if dry_run:
            return [{"op": o.op, "target": o.target, "policy_name": o.policy_name, "status": "dry_run"} for o in ops]
        clients: dict = {}

        def client(name):
            if name not in clients:
                clients[name] = self.session.client(name)
            return clients[name]

        results = []
        for op in ops:
            iam = client("iam") if op.op != "put_resource_policy" else None
            name = self.lab.names[op.target]
            is_user = op.target.endswith("-user")
            try:
                if op.op == "put_resource_policy":
                    client("s3").put_bucket_policy(Bucket=name, Policy=json.dumps(op.document))
                elif op.op == "put_inline_policy":
                    doc = json.dumps(op.document)
                    if is_user:
                        iam.put_user_policy(UserName=name, PolicyName=op.policy_name, PolicyDocument=doc)
                    else:
                        iam.put_role_policy(RoleName=name, PolicyName=op.policy_name, PolicyDocument=doc)
                elif op.op == "delete_inline_policy":
                    try:
                        if is_user:
                            iam.delete_user_policy(UserName=name, PolicyName=op.policy_name)
                        else:
                            iam.delete_role_policy(RoleName=name, PolicyName=op.policy_name)
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "NoSuchEntity":
                            raise  # already absent is idempotent success
                elif op.op == "put_trust_policy":
                    iam.update_assume_role_policy(RoleName=name, PolicyDocument=json.dumps(op.document))
                elif op.op == "set_access_key_status":
                    iam.update_access_key(UserName=name, AccessKeyId=op.access_key_id, Status=op.status)
                results.append({"op": op.op, "target": op.target, "policy_name": op.policy_name, "status": "applied"})
            except (ClientError, BotoCoreError) as exc:
                code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
                results.append({"op": op.op, "target": op.target, "policy_name": op.policy_name, "status": "failed", "error": code})
                break
        return results

    # ---- monitoring health / independent oracle ---------------------------------------------
    def monitoring_health(self) -> dict:
        """Read-only checks that the event pipeline can deliver: trail logging, rules enabled, queue backlog."""
        checks = []

        def run(name, fn):
            try:
                ok, detail = fn()
                checks.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})
            except (ClientError, BotoCoreError) as exc:
                code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
                checks.append({"check": name, "status": "UNKNOWN", "detail": code})

        if self.settings.cloudtrail_name:
            def trail():
                st = self.session.client("cloudtrail").get_trail_status(Name=self.settings.cloudtrail_name)
                err = st.get("LatestDeliveryError")
                return bool(st.get("IsLogging")) and not err, f"IsLogging={st.get('IsLogging')}" + (f", delivery error {err}" if err else "")
            run("CloudTrail logging", trail)
        for rule in self.settings.eventbridge_rules:
            def rule_state(rule=rule):
                state = self.session.client("events").describe_rule(Name=rule)["State"]
                return state.startswith("ENABLED"), f"{rule}: {state}"
            run(f"EventBridge rule {rule}", rule_state)
        if self.settings.sqs_queue_url:
            def queue():
                attrs = self.session.client("sqs").get_queue_attributes(
                    QueueUrl=self.settings.sqs_queue_url, AttributeNames=["ApproximateNumberOfMessages"])["Attributes"]
                backlog = int(attrs.get("ApproximateNumberOfMessages", 0))
                return backlog < 500, f"backlog {backlog} message(s)"
            run("SQS queue backlog", queue)
        return {"mode": "aws", "checks": checks}

    def oracle_check(self, items: list[dict]) -> dict:
        """Cross-check AegisTwin identity-side decisions with AWS's own IAM policy simulator (read-only).

        items: [{"principal_arn", "action", "resource_arn", "aegis"}]. The simulator evaluates identity policies,
        permission boundaries and SCPs (not resource policies here), so the comparison uses AegisTwin's identity-side result.
        """
        iam = self.session.client("iam")
        results = []
        for it in items:
            try:
                # Pass the context a real request carries; without aws:RequestedRegion, region-restricting SCPs
                # evaluate the key as missing and deny everything.
                r = iam.simulate_principal_policy(
                    PolicySourceArn=it["principal_arn"], ActionNames=[it["action"]], ResourceArns=[it["resource_arn"]],
                    ContextEntries=[{"ContextKeyName": "aws:RequestedRegion", "ContextKeyValues": [self.settings.aws_region],
                                     "ContextKeyType": "string"},
                                    {"ContextKeyName": "aws:SecureTransport", "ContextKeyValues": ["true"],
                                     "ContextKeyType": "boolean"}])["EvaluationResults"][0]
                aws = {"allowed": "ALLOW", "explicitDeny": "DENY", "implicitDeny": "IMPLICIT_DENY"}.get(r["EvalDecision"], r["EvalDecision"])
                agree = aws == it["aegis"] or (aws in ("DENY", "IMPLICIT_DENY") and it["aegis"] in ("DENY", "IMPLICIT_DENY"))
                org = (r.get("OrganizationsDecisionDetail") or {}).get("AllowedByOrganizations")
                results.append({**it, "aws": aws, "agree": agree, "allowed_by_org": org})
            except (ClientError, BotoCoreError) as exc:
                code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
                results.append({**it, "aws": "ERROR", "agree": None, "error": code})
        return {"available": True, "results": results,
                "agreement": sum(1 for r in results if r["agree"]) / len([r for r in results if r["agree"] is not None])
                if any(r["agree"] is not None for r in results) else None}

    # ---- verification probes -------------------------------------------------------------
    def test_session(self, principal: str):
        if self._test_sessions is not None:
            return self._test_sessions.get(principal)
        profile = {"lab-reports-user": self.settings.reports_test_profile,
                   "lab-document-user": self.settings.document_test_profile}.get(principal)
        if not profile:
            return None
        try:
            return make_session(profile, self.settings.aws_region)
        except Exception:  # noqa: BLE001 - ProfileNotFound etc.
            return None

    def probe(self, spec: dict) -> ProbeResult:
        session_obj = spec.get("session")
        if session_obj is not None:
            sess = self.role_sessions.get(session_obj.id)
            if sess is None:
                return ProbeResult("NO_TEST_CREDENTIALS", "controlled role-session credentials are not held by this backend process",
                                   source="aws-live")
        else:
            sess = self.test_session(spec["principal"])
            if sess is None:
                return ProbeResult("NO_TEST_CREDENTIALS", f"no controlled test profile configured for {spec['principal']}", source="aws-live")
        kind = spec["kind"]
        try:
            if kind == "s3_get":
                r = service_checks.s3_get(sess.client("s3"), self.lab.names[spec["resource"]], spec["key"])
            elif kind == "ddb_get":
                r = service_checks.dynamodb_get(sess.client("dynamodb"), self.lab.names[spec["resource"]], spec.get("customer_id", "CUST001"))
            elif kind == "assume_role":
                r = service_checks.assume_role(sess.client("sts"), self.lab.arn(spec["role"]))
            elif kind == "invoke":
                r = service_checks.invoke_document_service(sess.client("lambda"), self.lab.names["aegis-document-service"],
                                                           spec.get("customer_id", "CUST001"))
            else:
                return ProbeResult("UNEXPECTED_ERROR", f"unsupported probe {kind}", source="aws-live")
        except Exception as exc:  # noqa: BLE001
            outcome, detail = service_checks.classify_error(exc)
            return ProbeResult(outcome, detail, source="aws-live")
        return ProbeResult(r["outcome"], r["detail"], r.get("response"), source="aws-live")
