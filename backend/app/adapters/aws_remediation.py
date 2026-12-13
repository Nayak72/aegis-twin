"""AWS-mode adapter: account check, discovery, predefined remediation and live verification probes."""
from __future__ import annotations

import json
import sys
import threading
import time

from botocore.exceptions import BotoCoreError, ClientError

from ..config import REPO_ROOT, Settings
from ..core.changes import mask_key
from ..core.lab_model import LabMap, aws_lab_map, build_baseline_environment, principal_arn
from ..schemas import ChangeOp, Environment
from .aws_discovery import AwsDiscovery
from .fixture import ProbeResult

if str(REPO_ROOT / "lab") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "lab"))
import service_checks  # noqa: E402  (lab/service_checks.py)


def client_config(connect_timeout: int = 10, read_timeout: int = 30, max_attempts: int = 3):
    """Bounded SDK timeouts and retries for every client: a stalled connection fails in seconds (reported honestly)
    instead of hanging a workflow for minutes under botocore's defaults (60 s connect + 60 s read, legacy retries)."""
    from botocore.config import Config

    return Config(connect_timeout=connect_timeout, read_timeout=read_timeout,
                  retries={"max_attempts": max_attempts, "mode": "standard"})


IDENTITY_CACHE_SECONDS = 300


def _overall(checks: list[dict]) -> str:
    statuses = {c["status"] for c in checks}
    if not statuses:
        return "UNKNOWN"
    return "FAIL" if "FAIL" in statuses else ("UNKNOWN" if "UNKNOWN" in statuses else "PASS")


def make_session(profile: str | None, region: str, **kwargs):
    import boto3

    return boto3.Session(profile_name=profile, region_name=region, **kwargs) if profile else boto3.Session(region_name=region, **kwargs)


class AwsLab:
    mode = "aws"

    def __init__(self, settings: Settings, session=None, test_sessions: dict | None = None, org_session=None):
        self.settings = settings
        self.lab: LabMap = aws_lab_map(settings)
        self.session = session or make_session(settings.aws_profile, settings.aws_region)
        self._org_profile_error: str | None = None
        if org_session is not None:
            self.org_session = org_session
        elif settings.org_read_profile and session is None:
            try:
                self.org_session = make_session(settings.org_read_profile, settings.aws_region)
            except Exception as exc:  # noqa: BLE001
                self.org_session = None
                self._org_profile_error = (
                    f"AEGIS_ORG_READ_PROFILE '{settings.org_read_profile}' could not be loaded ({type(exc).__name__})."
                )
        else:
            self.org_session = None
        self._test_sessions = test_sessions  # injected in tests
        self.role_sessions: dict[str, object] = {}  # credential_ref -> boto3.Session (memory only, never persisted)
        self.designated_keys = dict(settings.designated_keys)
        self._identity_lock = threading.Lock()
        self._operator_check: tuple[float, dict] | None = None
        self._profile_checks: dict[str, tuple[float, dict, object]] = {}  # principal -> (checked_at, result, session)

    def client(self, name: str, session=None):
        return (session or self.session).client(name, config=client_config())

    # ---- identity / discovery ------------------------------------------------------------
    def caller_identity(self) -> dict:
        """sts:GetCallerIdentity of the operator profile (ARN, account and user id only; never credentials)."""
        r = self.client("sts").get_caller_identity()
        return {"account": r["Account"], "arn": r["Arn"], "user_id": r.get("UserId")}

    def caller_account(self) -> str:
        return self.caller_identity()["account"]

    def validate_operator(self, max_age: float = 0) -> dict:
        """Resolve the caller through STS and validate it: the lab account AND an explicitly authorized operator
        principal (exact ARN; an assumed-role session is matched by its role ARN). Never trusts whatever STS returns."""
        with self._identity_lock:
            if max_age and self._operator_check and time.monotonic() - self._operator_check[0] < max_age:
                return self._operator_check[1]
        allowed = self.settings.allowed_account_id
        try:
            ident = self.caller_identity()
        except Exception as exc:  # noqa: BLE001 - unresolvable identity blocks live operations
            code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
            result = {"check": "operator identity", "status": "UNKNOWN", "caller_arn": None, "account": None,
                      "detail": f"cannot resolve the operator identity through STS ({code}); check AWS_PROFILE "
                                f"{self.settings.aws_profile or '(default)'} credentials and network access"}
        else:
            principal = principal_arn(ident["arn"])
            if not allowed or ident["account"] != allowed:
                result = {"check": "operator identity", "status": "FAIL", "caller_arn": ident["arn"], "account": ident["account"],
                          "detail": f"caller account {ident['account']} is not the allowed lab account {allowed}; "
                                    "switch AWS_PROFILE to the lab operator profile"}
            elif principal not in self.lab.operator_arns:
                result = {"check": "operator identity", "status": "FAIL", "caller_arn": ident["arn"], "account": ident["account"],
                          "detail": f"caller {principal} is not an authorized operator ({', '.join(sorted(self.lab.operator_arns))}); "
                                    "set AWS_PROFILE to the authorized operator or add its exact ARN to AEGIS_AUTHORIZED_OPERATOR_ARNS"}
            else:
                result = {"check": "operator identity", "status": "PASS", "caller_arn": ident["arn"], "account": ident["account"],
                          "detail": f"caller {principal} is an authorized operator in lab account {allowed}"}
        with self._identity_lock:
            self._operator_check = (time.monotonic(), result)
        return result

    def allowed_account(self) -> str:
        return self.settings.allowed_account_id

    def discover(self) -> Environment:
        env = AwsDiscovery(self.session, self.lab, self.designated_keys, org_session=self.org_session,
                           expected_org_id=self.settings.expected_org_id).discover()
        if self._org_profile_error:
            env.guardrail_visibility = "unavailable"
            env.advisories = [*env.advisories, self._org_profile_error]
        return env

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
                clients[name] = self.client(name)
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
    def monitoring_health(self, detailed: bool = False) -> dict:
        """Read-only checks that the event pipeline can deliver: trail logging, rules enabled, queue backlog.

        When ``detailed=True``, also audits CloudTrail trail multi-region/global delivery, event selectors,
        EventBridge SQS targets, global IAM log region configuration, log bucket readability, and org profile health.
        """
        checks = []

        def _append_run(target_list, name, fn):
            try:
                ok, detail = fn()
                target_list.append({"check": name, "status": "PASS" if ok else "FAIL", "detail": detail})
            except (ClientError, BotoCoreError) as exc:
                code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
                target_list.append({"check": name, "status": "UNKNOWN", "detail": code})

        if self.settings.cloudtrail_name:
            def trail():
                st = self.client("cloudtrail").get_trail_status(Name=self.settings.cloudtrail_name)
                err = st.get("LatestDeliveryError")
                return bool(st.get("IsLogging")) and not err, f"IsLogging={st.get('IsLogging')}" + (f", delivery error {err}" if err else "")
            _append_run(checks, "CloudTrail logging", trail)
        for rule in self.settings.eventbridge_rules:
            def rule_state(rule=rule):
                state = self.client("events").describe_rule(Name=rule)["State"]
                return state.startswith("ENABLED"), f"{rule}: {state}"
            _append_run(checks, f"EventBridge rule {rule}", rule_state)
        if self.settings.sqs_queue_url:
            def queue():
                attrs = self.client("sqs").get_queue_attributes(
                    QueueUrl=self.settings.sqs_queue_url, AttributeNames=["ApproximateNumberOfMessages"])["Attributes"]
                backlog = int(attrs.get("ApproximateNumberOfMessages", 0))
                return backlog < 500, f"backlog {backlog} message(s)"
            _append_run(checks, "SQS queue backlog", queue)

        extended_checks: list[dict] = []
        if detailed:
            if self.settings.cloudtrail_name:
                def trail_topology():
                    trails = self.client("cloudtrail").describe_trails(
                        trailNameList=[self.settings.cloudtrail_name], includeShadowTrails=True
                    ).get("trailList", [])
                    if not trails:
                        return False, f"Trail {self.settings.cloudtrail_name} not found"
                    t = trails[0]
                    multi = bool(t.get("IsMultiRegionTrail"))
                    glob = bool(t.get("IncludeGlobalServiceEvents"))
                    return multi and glob, f"IsMultiRegionTrail={multi}, IncludeGlobalServiceEvents={glob}"
                _append_run(extended_checks, "CloudTrail topology", trail_topology)

                def event_selectors():
                    sel = self.client("cloudtrail").get_event_selectors(TrailName=self.settings.cloudtrail_name)
                    classic = sel.get("EventSelectors") or []
                    adv = sel.get("AdvancedEventSelectors") or []
                    has_mgmt = any(s.get("IncludeManagementEvents") for s in classic) or any(
                        any(fs.get("Field") == "eventCategory" and "Management" in (fs.get("Equals") or []) for fs in a.get("FieldSelectors", []))
                        for a in adv
                    )
                    has_data = any(bool(s.get("DataResources")) for s in classic) or any(
                        any(fs.get("Field") == "eventCategory" and "Data" in (fs.get("Equals") or []) for fs in a.get("FieldSelectors", []))
                        for a in adv
                    )
                    return has_mgmt and has_data, f"management_events={has_mgmt}, data_events={has_data}"
                _append_run(extended_checks, "CloudTrail event selectors", event_selectors)

            for rule in self.settings.eventbridge_rules:
                def rule_targets(rule=rule):
                    targets = self.client("events").list_targets_by_rule(Rule=rule).get("Targets", [])
                    q_name = self.settings.sqs_queue_url.rsplit("/", 1)[-1] if self.settings.sqs_queue_url else ""
                    matched = [t.get("Arn", "") for t in targets if ":sqs:" in (t.get("Arn") or "") and (not q_name or t.get("Arn", "").endswith(f":{q_name}"))]
                    return bool(matched), f"{rule}: {len(matched)} SQS target(s) matched (total {len(targets)})"
                _append_run(extended_checks, f"EventBridge targets {rule}", rule_targets)

            if self.settings.sqs_queue_url:
                def queue_inflight():
                    attrs = self.client("sqs").get_queue_attributes(
                        QueueUrl=self.settings.sqs_queue_url,
                        AttributeNames=["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible"],
                    )["Attributes"]
                    vis = int(attrs.get("ApproximateNumberOfMessages", 0))
                    inv = int(attrs.get("ApproximateNumberOfMessagesNotVisible", 0))
                    return True, f"visible={vis}, in_flight={inv}"
                _append_run(extended_checks, "SQS in-flight delivery", queue_inflight)

            log_bucket = self.lab.names.get("aegis-cloudtrail-logs")
            if log_bucket:
                has_us_east_1 = "us-east-1" in (self.settings.cloudtrail_global_regions or [])
                extended_checks.append({
                    "check": "CloudTrail global IAM log regions",
                    "status": "PASS" if has_us_east_1 else "FAIL",
                    "detail": (
                        f"regions={self.settings.cloudtrail_global_regions}"
                        if has_us_east_1
                        else f"CLOUDTRAIL_GLOBAL_REGIONS={self.settings.cloudtrail_global_regions} omits us-east-1 (global IAM events may be missed)"
                    ),
                })

                def log_bucket_access():
                    resp = self.client("s3").list_objects_v2(
                        Bucket=log_bucket, Prefix=f"AWSLogs/{self.lab.account_id}/CloudTrail/", MaxKeys=1
                    )
                    return True, f"bucket {log_bucket} readable (KeyCount={resp.get('KeyCount', 0)})"
                _append_run(extended_checks, "CloudTrail log S3 fallback", log_bucket_access)

            if self._org_profile_error:
                extended_checks.append({
                    "check": "Organizations read profile",
                    "status": "FAIL",
                    "detail": self._org_profile_error,
                })
            elif self.org_session is not None:
                def org_profile_ok():
                    ident = self.client("sts", self.org_session).get_caller_identity()
                    return True, f"profile {self.settings.org_read_profile} resolved to {ident.get('Arn')}"
                _append_run(extended_checks, "Organizations read profile", org_profile_ok)

        # Operator re-checked every call (its own reads are skipped as operator activity); test-profile bindings use the
        # 5-minute cache: each check is a GetCallerIdentity BY the lab user, and polling would add CloudTrail noise that
        # counts toward that identity's R06 rate limit.
        identity_checks = self.identity_checks(refresh=False)
        for c in checks + extended_checks + identity_checks:  # boolean mirror of the authoritative status (UNKNOWN is never ok)
            c["ok"] = c["status"] == "PASS"
        out = {
            "mode": "aws",
            "status": _overall(checks),
            "checks": checks,
            "identity_status": _overall(identity_checks),
            "identity_checks": identity_checks,
        }
        if detailed:
            out["extended_status"] = _overall(extended_checks) if extended_checks else "NOT_APPLICABLE"
            out["extended_checks"] = extended_checks
        return out

    def identity_checks(self, refresh: bool = False) -> list[dict]:
        """Operator identity + controlled test-profile bindings (ARNs and masked key ids only)."""
        op = self.validate_operator()
        out = [{"check": "Operator identity", "status": op["status"], "detail": op["detail"], "caller_arn": op.get("caller_arn")}]
        for principal in ("lab-reports-user", "lab-document-user"):
            b = self.test_profile_binding(principal, refresh=refresh)
            out.append({"check": f"Test profile {b['profile'] or '(not configured)'} -> {principal}", "status": b["status"],
                        "detail": b["detail"], "principal": principal, "resolved_arn": b.get("resolved_arn")})
        return out

    def oracle_check(self, items: list[dict]) -> dict:
        """Cross-check AegisTwin identity-side decisions with AWS's own IAM policy simulator (read-only).

        items: [{"principal_arn", "action", "resource_arn", "aegis"}]. The simulator evaluates identity policies,
        permission boundaries and SCPs (not resource policies here), so the comparison uses AegisTwin's identity-side result.
        """
        iam = self.client("iam")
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
    def _profile_for(self, principal: str) -> str | None:
        return {"lab-reports-user": self.settings.reports_test_profile,
                "lab-document-user": self.settings.document_test_profile}.get(principal)

    def test_profile_binding(self, principal: str, refresh: bool = False) -> dict:
        """Validate that a controlled test profile resolves to exactly its intended lab IAM user (STS ARN in the lab
        account) and, when a designated key is configured, that it signs with that designated access key ID.

        Returns {"status": PASS|FAIL|UNKNOWN, ...}; key ids are masked and secrets never leave the SDK."""
        profile = self._profile_for(principal)
        expected = self.lab.arn(principal)
        base = {"principal": principal, "profile": profile, "expected_arn": expected}
        if self._test_sessions is not None:  # injected test doubles
            sess = self._test_sessions.get(principal)
            return {**base, "status": "PASS" if sess is not None else "UNKNOWN", "session": sess,
                    "detail": "injected test session" if sess is not None else "no injected test session"}
        if not refresh and principal in self._profile_checks:
            checked_at, result, sess = self._profile_checks[principal]
            if time.monotonic() - checked_at < IDENTITY_CACHE_SECONDS:
                return {**result, "session": sess}
        if not profile:
            result, sess = {**base, "status": "UNKNOWN",
                            "detail": f"no controlled test profile configured for {principal} "
                                      f"({'AEGIS_REPORTS_TEST_PROFILE' if principal == 'lab-reports-user' else 'AEGIS_DOCUMENT_TEST_PROFILE'})"}, None
        else:
            try:
                sess = make_session(profile, self.settings.aws_region)
                ident = self.client("sts", sess).get_caller_identity()
                creds = sess.get_credentials()
                key_id = creds.access_key if creds is not None else None
            except Exception as exc:  # noqa: BLE001 - ProfileNotFound, NoCredentials, InvalidClientTokenId, network...
                code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
                result, sess = {**base, "status": "UNKNOWN" if code in ("EndpointConnectionError", "ConnectTimeoutError",
                                                                         "ReadTimeoutError") else "FAIL",
                                "detail": f"profile {profile} could not be resolved through STS ({code})"}, None
            else:
                designated = self.designated_keys.get(principal)
                if ident["Account"] != self.settings.allowed_account_id or ident["Arn"] != expected:
                    result, sess = {**base, "status": "FAIL", "resolved_arn": ident["Arn"],
                                    "detail": f"profile {profile} resolves to {ident['Arn']}, not {expected}; "
                                              "fix the profile's credentials in ~/.aws/credentials"}, None
                elif designated and key_id != designated:
                    result, sess = {**base, "status": "FAIL", "resolved_arn": ident["Arn"], "access_key_id": mask_key(key_id),
                                    "detail": f"profile {profile} signs with access key {mask_key(key_id)}, not the designated "
                                              f"lab key {mask_key(designated)}"}, None
                else:
                    result = {**base, "status": "PASS", "resolved_arn": ident["Arn"], "access_key_id": mask_key(key_id),
                              "detail": f"profile {profile} resolves to {expected}"
                                        + (f" with designated key {mask_key(designated)}" if designated else
                                           " (no designated key configured to compare)")}
        self._profile_checks[principal] = (time.monotonic(), result, sess)
        return {**result, "session": sess}

    def test_session(self, principal: str):
        """A session for a controlled test identity, only if its profile binding validated (never an unchecked profile)."""
        if self._test_sessions is not None:
            return self._test_sessions.get(principal)
        b = self.test_profile_binding(principal)
        return b["session"] if b["status"] == "PASS" else None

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
                detail = (self.test_profile_binding(spec["principal"]).get("detail") if self._test_sessions is None
                          else f"no controlled test session for {spec['principal']}")
                return ProbeResult("NO_TEST_CREDENTIALS", detail or f"no validated test profile for {spec['principal']}", source="aws-live")
        kind = spec["kind"]
        try:
            if kind == "s3_get":
                r = service_checks.s3_get(self.client("s3", sess), self.lab.names[spec["resource"]], spec["key"])
            elif kind == "ddb_get":
                r = service_checks.dynamodb_get(self.client("dynamodb", sess), self.lab.names[spec["resource"]], spec.get("customer_id", "CUST001"))
            elif kind == "assume_role":
                r = service_checks.assume_role(self.client("sts", sess), self.lab.arn(spec["role"]))
            elif kind == "invoke":
                r = service_checks.invoke_document_service(self.client("lambda", sess), self.lab.names["aegis-document-service"],
                                                           spec.get("customer_id", "CUST001"))
            else:
                return ProbeResult("UNEXPECTED_ERROR", f"unsupported probe {kind}", source="aws-live")
        except Exception as exc:  # noqa: BLE001
            outcome, detail = service_checks.classify_error(exc)
            return ProbeResult(outcome, detail, source="aws-live")
        return ProbeResult(r["outcome"], r["detail"], r.get("response"), source="aws-live")
