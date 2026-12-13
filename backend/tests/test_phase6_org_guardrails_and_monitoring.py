"""Phase 6 tests: hierarchical SCP & RCP evaluation, org read profile validation, extended monitoring & evidence gating."""
from __future__ import annotations

import json

import boto3
from botocore.stub import Stubber

from app.adapters.aws_discovery import AwsDiscovery
from app.adapters.aws_remediation import AwsLab
from app.config import Settings
from app.core.lab_model import aws_lab_map, utcnow
from app.core.permissions import ALLOW, DENY, IMPLICIT_DENY, UNKNOWN, authorize, principal_for
from app.database import session_scope
from app.models import EventRow, IncidentRow, ScenarioRunRow
from app.schemas import Environment, Identity, OrganizationalLevel, Policy, Resource
from app.services import live_evidence_gate, scenario_workspace as ws
from app.services.runtime import Runtime
from test_aws_adapters import FakeSession, _stub_discovery, client, lab


ACCT = "533011766672"
ORG_ACCT = "999900001111"


def _allow_all(name: str, action: str = "*") -> Policy:
    return Policy(
        name=name,
        kind="managed",
        document={"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}]},
    )


def _deny_stmt(name: str, action: str, resource: str = "*") -> Policy:
    return Policy(
        name=name,
        kind="managed",
        document={"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": action, "Resource": resource}]},
    )


def _rcp_allow_all(name: str, action: str = "*") -> Policy:
    return Policy(
        name=name,
        kind="managed",
        document={
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": "*", "Action": action, "Resource": "*"}],
        },
    )


def _rcp_deny(name: str, action: str, condition: dict | None = None) -> Policy:
    stmt: dict = {"Effect": "Deny", "Principal": "*", "Action": action, "Resource": "*"}
    if condition is not None:
        stmt["Condition"] = condition
    return Policy(name=name, kind="managed", document={"Version": "2012-10-17", "Statement": [stmt]})


def _base_env(org_levels: list[OrganizationalLevel], **extra) -> Environment:
    user = Identity(
        id="lab-reports-user",
        name="aegistwin-lab-reports-user",
        type="IAM_USER",
        arn=f"arn:aws:iam::{ACCT}:user/aegistwin-lab-reports-user",
        policies=[_allow_all("p-ident", "*")],
    )
    slr = Identity(
        id="slr-role",
        name="AWSServiceRoleForTrustedAdvisor",
        type="IAM_ROLE",
        arn=f"arn:aws:iam::{ACCT}:role/aws-service-role/trustedadvisor.amazonaws.com/AWSServiceRoleForTrustedAdvisor",
        policies=[_allow_all("p-slr", "*")],
        service_linked_role=True,
    )
    s3_res = Resource(
        id="aegis-sensitive-data",
        name="aegis-sensitive-data",
        type="S3_BUCKET",
        arn="arn:aws:s3:::aegis-sensitive-data",
        critical=True,
    )
    return Environment(
        mode="aws",
        account_id=ACCT,
        region="ap-southeast-2",
        identities=[user, slr],
        resources=[s3_res],
        org_levels=org_levels,
        resource_org_levels=extra.pop("resource_org_levels", org_levels),
        scp_enabled=extra.pop("scp_enabled", True),
        rcp_enabled=extra.pop("rcp_enabled", False),
        guardrail_visibility=extra.pop("guardrail_visibility", "complete"),
        **extra,
    )


# ---------------------------------------------------------------------------- hierarchical SCP tests
def test_hierarchical_scp_enforces_every_level_intersection_and_ancestor_denies():
    # Root allows *, Parent OU allows ONLY s3:GetObject, Account allows * -> union flattening would wrongly allow dynamodb!
    levels = [
        OrganizationalLevel(level_type="root", target_id="r-root", policies=[_allow_all("scp:FullAWSAccess", "*")]),
        OrganizationalLevel(level_type="ou", target_id="ou-lab", policies=[_allow_all("scp:S3Only", "s3:GetObject")]),
        OrganizationalLevel(level_type="account", target_id=ACCT, policies=[_allow_all("scp:FullAWSAccess", "*")]),
    ]
    env = _base_env(levels)
    p = principal_for(env.identity("lab-reports-user"), env=env)
    assert authorize(p, "s3:GetObject", "arn:aws:s3:::aegis-sensitive-data/documents/a.json", account_id=ACCT).result == ALLOW
    assert authorize(p, "dynamodb:GetItem", f"arn:aws:dynamodb:ap-southeast-2:{ACCT}:table/customers", account_id=ACCT).result == IMPLICIT_DENY

    # Explicit Deny at Root overrides Account FullAWSAccess
    levels_deny = [
        OrganizationalLevel(
            level_type="root",
            target_id="r-root",
            policies=[_allow_all("scp:FullAWSAccess", "*"), _deny_stmt("scp:RootDenyS3", "s3:GetObject", "arn:aws:s3:::aegis-sensitive-data/*")],
        ),
        OrganizationalLevel(level_type="ou", target_id="ou-lab", policies=[_allow_all("scp:FullAWSAccess", "*")]),
        OrganizationalLevel(level_type="account", target_id=ACCT, policies=[_allow_all("scp:FullAWSAccess", "*")]),
    ]
    env2 = _base_env(levels_deny)
    p2 = principal_for(env2.identity("lab-reports-user"), env=env2)
    assert authorize(p2, "s3:GetObject", "arn:aws:s3:::aegis-sensitive-data/documents/a.json", account_id=ACCT).result == DENY


def test_scp_management_account_and_service_linked_role_exemptions():
    restrictive = [
        OrganizationalLevel(
            level_type="root",
            target_id="r-root",
            policies=[_deny_stmt("scp:BlockAllS3", "s3:*", "*")],
        ),
    ]
    mgmt_env = _base_env(restrictive, is_management_account=True)
    assert authorize(principal_for(mgmt_env.identity("lab-reports-user"), env=mgmt_env), "s3:GetObject", "arn:aws:s3:::aegis-sensitive-data/a", account_id=ACCT).result == ALLOW

    member_env = _base_env(restrictive, is_management_account=False)
    assert authorize(principal_for(member_env.identity("lab-reports-user"), env=member_env), "s3:GetObject", "arn:aws:s3:::aegis-sensitive-data/a", account_id=ACCT).result == DENY
    # Service-linked role exempt from SCP even in a restricted member account
    assert authorize(principal_for(member_env.identity("slr-role"), env=member_env), "s3:GetObject", "arn:aws:s3:::aegis-sensitive-data/a", account_id=ACCT).result == ALLOW


def test_scp_incomplete_ancestry_or_conditional_policy_preserves_unknown():
    incomplete_levels = [
        OrganizationalLevel(level_type="ou", target_id="ou-lab", policies=[_allow_all("scp:Full")], ancestry_complete=False),
        OrganizationalLevel(level_type="account", target_id=ACCT, policies=[_allow_all("scp:Full")], ancestry_complete=False),
    ]
    env = _base_env(incomplete_levels, guardrail_visibility="observed_only")
    dec = authorize(principal_for(env.identity("lab-reports-user"), env=env), "s3:GetObject", "arn:aws:s3:::aegis-sensitive-data/x", account_id=ACCT)
    assert dec.result == UNKNOWN

    cond_levels = [
        OrganizationalLevel(
            level_type="root",
            target_id="r-root",
            policies=[
                _allow_all("scp:Full"),
                Policy(
                    name="scp:CondDeny",
                    kind="managed",
                    document={
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Deny",
                                "Action": "s3:GetObject",
                                "Resource": "*",
                                "Condition": {"StringEquals": {"aws:CustomUnsupportedKey": "x"}},
                            }
                        ],
                    },
                ),
            ],
        )
    ]
    env_cond = _base_env(cond_levels)
    assert authorize(principal_for(env_cond.identity("lab-reports-user"), env=env_cond), "s3:GetObject", "arn:aws:s3:::aegis-sensitive-data/x", account_id=ACCT).result == UNKNOWN


# ---------------------------------------------------------------------------- hierarchical RCP tests
def test_hierarchical_rcp_applies_to_resource_hierarchy_only_for_supported_services():
    # S3 and STS are RCP-supported; DynamoDB is NOT in RCP_SUPPORTED_SERVICES.
    res_levels = [
        OrganizationalLevel(
            level_type="root",
            target_id="r-root",
            policies=[_allow_all("scp:Full")],
            rcp_policies=[_rcp_allow_all("rcp:Full"), _rcp_deny("rcp:DenyS3AndDdb", "s3:GetObject")],
        ),
        OrganizationalLevel(
            level_type="account",
            target_id=ACCT,
            policies=[_allow_all("scp:Full")],
            rcp_policies=[_rcp_allow_all("rcp:AcctFull")],
        ),
    ]
    env = _base_env(
        [OrganizationalLevel(level_type="root", target_id="r-root", policies=[_allow_all("scp:Full")])],
        resource_org_levels=res_levels,
        rcp_enabled=True,
    )
    p = principal_for(env.identity("lab-reports-user"), env=env)
    assert authorize(p, "s3:GetObject", "arn:aws:s3:::aegis-sensitive-data/documents/a.json", account_id=ACCT).result == DENY
    # Unsupported service DynamoDB is not blocked by RCP even if an RCP statement mentions *
    assert authorize(p, "dynamodb:GetItem", f"arn:aws:dynamodb:ap-southeast-2:{ACCT}:table/customers", account_id=ACCT).result == ALLOW

    # Conditional unknown Deny sibling at same level must preserve UNKNOWN (never swallowed by Allow!)
    unk_levels = [
        OrganizationalLevel(
            level_type="root",
            target_id="r-root",
            policies=[_allow_all("scp:Full")],
            rcp_policies=[
                _rcp_allow_all("rcp:Full"),
                _rcp_deny("rcp:CondDeny", "s3:GetObject", condition={"StringEquals": {"aws:UnknownKey": "v"}}),
            ],
        ),
    ]
    env_unk = _base_env(
        [OrganizationalLevel(level_type="root", target_id="r-root", policies=[_allow_all("scp:Full")])],
        resource_org_levels=unk_levels,
        rcp_enabled=True,
    )
    assert authorize(principal_for(env_unk.identity("lab-reports-user"), env=env_unk), "s3:GetObject", "arn:aws:s3:::aegis-sensitive-data/documents/a.json", account_id=ACCT).result == UNKNOWN


# ---------------------------------------------------------------------------- AwsDiscovery hierarchical guardrails & org profile
def test_discovery_walks_full_hierarchy_and_validates_org_read_profile(settings):
    lm = lab()
    lm = aws_lab_map(
        Settings(
            mode="aws",
            aws_region="us-east-1",
            allowed_account_id="123456789012",
            aws_names=lm.names,
        )
    )
    clients = {n: client(n) for n in ("iam", "s3", "dynamodb", "lambda")}
    stubs = {n: Stubber(c) for n, c in clients.items()}
    _stub_discovery(stubs["iam"], stubs["s3"], stubs["dynamodb"], stubs["lambda"], lm)
    for s in stubs.values():
        s.activate()

    org = client("organizations")
    full_doc = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    rcp_doc = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]})
    with Stubber(org) as so:
        so.add_response("describe_organization", {"Organization": {"Id": "o-1234567890", "MasterAccountId": ORG_ACCT}})
        so.add_response("describe_account", {"Account": {"Id": "123456789012", "Status": "ACTIVE"}}, {"AccountId": "123456789012"})
        so.add_response("list_policies_for_target", {"Policies": [{"Id": "p-Full", "Name": "FullAWSAccess"}]},
                        {"TargetId": "123456789012", "Filter": "SERVICE_CONTROL_POLICY"})
        so.add_response("describe_policy", {"Policy": {"Content": full_doc}}, {"PolicyId": "p-Full"})
        so.add_response("list_roots", {"Roots": [{"Id": "r-ab12", "PolicyTypes": [
            {"Type": "SERVICE_CONTROL_POLICY", "Status": "ENABLED"},
            {"Type": "RESOURCE_CONTROL_POLICY", "Status": "ENABLED"},
        ]}]})
        so.add_response("list_parents", {"Parents": [{"Id": "ou-1111-22222222", "Type": "ORGANIZATIONAL_UNIT"}]}, {"ChildId": "123456789012"})
        so.add_response("list_parents", {"Parents": [{"Id": "r-ab12", "Type": "ROOT"}]}, {"ChildId": "ou-1111-22222222"})
        # Top-down policy fetches: Root (SCP+RCP), OU (SCP+RCP), Account (RCP only; SCP reused)
        so.add_response("list_policies_for_target", {"Policies": [{"Id": "p-RootSCP", "Name": "RootSCP"}]},
                        {"TargetId": "r-ab12", "Filter": "SERVICE_CONTROL_POLICY"})
        so.add_response("describe_policy", {"Policy": {"Content": full_doc}}, {"PolicyId": "p-RootSCP"})
        so.add_response("list_policies_for_target", {"Policies": [{"Id": "p-RootRCP", "Name": "RootRCP"}]},
                        {"TargetId": "r-ab12", "Filter": "RESOURCE_CONTROL_POLICY"})
        so.add_response("describe_policy", {"Policy": {"Content": rcp_doc}}, {"PolicyId": "p-RootRCP"})
        so.add_response("list_policies_for_target", {"Policies": [{"Id": "p-OUSCP", "Name": "OUSCP"}]},
                        {"TargetId": "ou-1111-22222222", "Filter": "SERVICE_CONTROL_POLICY"})
        so.add_response("describe_policy", {"Policy": {"Content": full_doc}}, {"PolicyId": "p-OUSCP"})
        so.add_response("list_policies_for_target", {"Policies": []},
                        {"TargetId": "ou-1111-22222222", "Filter": "RESOURCE_CONTROL_POLICY"})
        so.add_response("list_policies_for_target", {"Policies": []},
                        {"TargetId": "123456789012", "Filter": "RESOURCE_CONTROL_POLICY"})
        env = AwsDiscovery(FakeSession(clients), lm, {}, org_session=FakeSession({"organizations": org})).discover()
        so.assert_no_pending_responses()
    assert env.guardrail_visibility == "complete"
    assert env.org_id == "o-1234567890"
    assert env.scp_enabled is True and env.rcp_enabled is True
    assert [lvl.level_type for lvl in env.org_levels] == ["root", "ou", "account"]
    assert all(lvl.ancestry_complete for lvl in env.org_levels)

    # Wrong org profile (AccountNotFoundException) -> fails closed cleanly as unavailable
    org_bad = client("organizations")
    for s in stubs.values():
        pass
    clients2 = {n: client(n) for n in ("iam", "s3", "dynamodb", "lambda")}
    stubs2 = {n: Stubber(c) for n, c in clients2.items()}
    _stub_discovery(stubs2["iam"], stubs2["s3"], stubs2["dynamodb"], stubs2["lambda"], lm)
    for s in stubs2.values():
        s.activate()
    with Stubber(org_bad) as sb:
        sb.add_response("describe_organization", {"Organization": {"Id": "o-otherorg", "MasterAccountId": ORG_ACCT}})
        sb.add_client_error("describe_account", "AccountNotFoundException")
        env_bad = AwsDiscovery(FakeSession(clients2), lm, {}, org_session=FakeSession({"organizations": org_bad})).discover()
    assert env_bad.guardrail_visibility == "unavailable"
    assert any("AEGIS_ORG_READ_PROFILE" in a for a in env_bad.advisories)


# ---------------------------------------------------------------------------- detailed monitoring & evidence gating
def test_detailed_monitoring_health_flags_missing_us_east_1_and_handles_access_denied(tmp_path):
    ct, ev, sqs, s3, sts = client("cloudtrail"), client("events"), client("sqs"), client("s3"), client("sts")
    cfg = Settings(
        mode="aws",
        aws_region="ap-southeast-2",
        allowed_account_id=ACCT,
        cloudtrail_name="aegistwin-lab-trail",
        eventbridge_rules=["rule-a"],
        sqs_queue_url=f"https://sqs.ap-southeast-2.amazonaws.com/{ACCT}/aegistwin-lab-events",
        aws_names={**lab().names, "aegis-cloudtrail-logs": "aegistwin-lab-cloudtrail-logs"},
        cloudtrail_global_regions=["ap-southeast-2"],  # intentionally omits us-east-1!
        runtime_dir=tmp_path / "runtime",
        snapshot_dir=tmp_path / "snap",
        report_dir=tmp_path / "rep",
    )
    lab_ = AwsLab(cfg, session=FakeSession({"cloudtrail": ct, "events": ev, "sqs": sqs, "s3": s3, "sts": sts}))
    with Stubber(ct) as sc, Stubber(ev) as se, Stubber(sqs) as sq, Stubber(s3) as ss, Stubber(sts) as sst:
        sc.add_response("get_trail_status", {"IsLogging": True})
        sc.add_response("describe_trails", {"trailList": [{"Name": "aegistwin-lab-trail", "IsMultiRegionTrail": True, "IncludeGlobalServiceEvents": True}]})
        sc.add_client_error("get_event_selectors", "AccessDeniedException")
        se.add_response("describe_rule", {"Name": "rule-a", "State": "ENABLED"})
        se.add_response("list_targets_by_rule", {"Targets": [{"Id": "t1", "Arn": f"arn:aws:sqs:ap-southeast-2:{ACCT}:aegistwin-lab-events"}]})
        sq.add_response("get_queue_attributes", {"Attributes": {"ApproximateNumberOfMessages": "0"}})
        sq.add_response("get_queue_attributes", {"Attributes": {"ApproximateNumberOfMessages": "0", "ApproximateNumberOfMessagesNotVisible": "1"}})
        ss.add_response("list_objects_v2", {"KeyCount": 0})
        sst.add_response("get_caller_identity", {"Account": ACCT, "Arn": f"arn:aws:iam::{ACCT}:user/aegistwin-lab-operator", "UserId": "u1"})
        health = lab_.monitoring_health(detailed=True)
    ext = {c["check"]: c["status"] for c in health["extended_checks"]}
    assert ext["CloudTrail topology"] == "PASS"
    assert ext["CloudTrail event selectors"] == "UNKNOWN"
    assert ext["EventBridge targets rule-a"] == "PASS"
    assert ext["CloudTrail global IAM log regions"] == "FAIL"
    assert ext["CloudTrail log S3 fallback"] == "PASS"
    assert health["extended_status"] == "FAIL"


def test_evidence_gate_counts_progress_and_reconciles_early_events(tmp_path):
    from app.database import init_engine

    cfg = Settings(
        mode="aws",
        aws_region="us-east-1",
        allowed_account_id="123456789012",
        database_url=f"sqlite:///{(tmp_path / 'p6.db').as_posix()}",
        runtime_dir=tmp_path / "runtime",
        snapshot_dir=tmp_path / "snap",
        report_dir=tmp_path / "rep",
    )
    init_engine(cfg.database_url)
    now = utcnow()
    with session_scope() as db:
        db.add(
            ScenarioRunRow(
                environment_id=cfg.environment_id,
                run_id="run-p6",
                scenario_id="excessive_s3_access",
                status="WAITING_FOR_EVIDENCE",
                active=True,
                archived=False,
                mode="aws",
                details_json=json.dumps({
                    "activity_status": "EXECUTED",
                    "activity_requests": [
                        {"step": "s1", "outcome": "ALLOWED", "request_id": "req-1", "event_source": "s3.amazonaws.com", "event_name": "GetObject", "actor_identity": "lab-reports-user"},
                        {"step": "s2", "outcome": "ALLOWED", "request_id": "req-2", "event_source": "s3.amazonaws.com", "event_name": "GetObject", "actor_identity": "lab-reports-user"},
                    ],
                }),
            )
        )
        # Early event stored in EventRow BEFORE detection / attribution ran
        db.add(
            EventRow(
                environment_id=cfg.environment_id,
                event_id="ev-early-1",
                event_time=now,
                received_at=now,
                event_source="s3.amazonaws.com",
                event_name="GetObject",
                actor_identity="lab-reports-user",
                target_resource="aegis-sensitive-data",
                source_ip="198.51.100.1",
                outcome="success",
                normalized_data_json=json.dumps({
                    "event_id": "ev-early-1",
                    "event_time": now.isoformat(),
                    "event_source": "s3.amazonaws.com",
                    "service": "s3",
                    "event_name": "GetObject",
                    "actor_identity": "lab-reports-user",
                    "actor_arn": "arn:aws:iam::123456789012:user/aegistwin-lab-reports-user",
                    "target_resources": ["aegis-sensitive-data"],
                    "object_key": "documents/customers.csv",
                    "request_id": "req-1",
                    "outcome": "success",
                    "data_source": "live",
                    "source_ip": "198.51.100.1",
                }),
                data_source="live",
            )
        )

    from fakes import RecordingAwsLikeAdapter

    adapter = RecordingAwsLikeAdapter(cfg, account="123456789012")
    rt = Runtime(cfg, adapter)
    ws.reconcile_run_evidence(rt, "excessive_s3_access", "run-p6")
    prog = live_evidence_gate.readiness("excessive_s3_access", "run-p6")
    assert prog["ready"] is False
    assert prog["reason"] == "activity_events_pending"
    assert prog["matched_count"] == 1
    assert prog["expected_count"] == 2
    assert prog["missing_request_ids"] == ["req-2"]
