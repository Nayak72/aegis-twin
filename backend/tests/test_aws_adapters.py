"""AWS adapter tests using botocore Stubber - no credentials, no network."""
import io
import json

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from botocore.stub import ANY, Stubber

from app.adapters.aws_discovery import AwsDiscovery, DiscoveryError
from app.adapters.aws_events import EnvelopeError, SqsConsumer, parse_envelope
from app.adapters.aws_remediation import AwsLab, service_checks
from app.config import Settings
from app.core.lab_model import LabMap, approved_policies, approved_trust
from app.schemas import ChangeOp

ACCT = "123456789012"
NAMES = {"lab-reports-user": "r-user", "lab-document-user": "d-user", "lab-analytics-role": "a-role", "lab-lambda-role": "l-role",
         "aegis-sensitive-data": "sens-bkt", "aegis-report-assets": "rep-bkt", "aegis-cloudtrail-logs": "ct-bkt",
         "aegis-customers": "cust-tbl", "aegis-document-service": "doc-fn"}
TAGS = [{"Key": "aegistwin", "Value": "lab"}]


def client(name):
    return boto3.Session(aws_access_key_id="testing", aws_secret_access_key="testing", region_name="us-east-1").client(name)


class FakeSession:
    def __init__(self, clients):
        self.clients = clients
        self.region_name = "us-east-1"

    def client(self, name, **kwargs):  # accepts botocore config like boto3.Session
        return self.clients[name]


def settings():
    return Settings(mode="aws", allowed_account_id=ACCT, aws_names=dict(NAMES), sqs_queue_url="https://sqs/q",
                    designated_keys={"lab-reports-user": "AKIAREPORTSKEY000001"})


def lab():
    return LabMap(ACCT, "us-east-1", dict(NAMES), ["aegistwin-lab-operator"])


# ---------------------------------------------------------------- discovery
def _stub_discovery(iam_stub, s3_stub, ddb_stub, lam_stub, lm):
    for logical in ["lab-reports-user", "lab-document-user"]:
        n = NAMES[logical]
        iam_stub.add_response("get_user", {"User": {"UserName": n, "UserId": "AIDAXXXXXXXXXXXXXXXXX", "Arn": lm.arn(logical), "Path": "/",
                                                    "CreateDate": "2026-01-01T00:00:00Z"}}, {"UserName": n})
        iam_stub.add_response("list_user_tags", {"Tags": TAGS}, {"UserName": n})
        pols = approved_policies(lm, logical)
        iam_stub.add_response("list_user_policies", {"PolicyNames": list(pols)}, {"UserName": n})
        for p, d in pols.items():
            iam_stub.add_response("get_user_policy", {"UserName": n, "PolicyName": p, "PolicyDocument": json.dumps(d)},
                                  {"UserName": n, "PolicyName": p})
        iam_stub.add_response("list_attached_user_policies", {"AttachedPolicies": []}, {"UserName": n})
        keys = [{"UserName": n, "AccessKeyId": "AKIAREPORTSKEY000001", "Status": "Active"}] if logical == "lab-reports-user" else []
        iam_stub.add_response("list_access_keys", {"AccessKeyMetadata": keys}, {"UserName": n})
    for logical in ["lab-analytics-role", "lab-lambda-role"]:
        n = NAMES[logical]
        iam_stub.add_response("get_role", {"Role": {"RoleName": n, "RoleId": "AROAXXXXXXXXXXXXXXXXX", "Arn": lm.arn(logical), "Path": "/",
                                                    "CreateDate": "2026-01-01T00:00:00Z",
                                                    "AssumeRolePolicyDocument": json.dumps(approved_trust(lm, logical)), "Tags": TAGS}},
                              {"RoleName": n})
        pols = approved_policies(lm, logical)
        iam_stub.add_response("list_role_policies", {"PolicyNames": list(pols)}, {"RoleName": n})
        for p, d in pols.items():
            iam_stub.add_response("get_role_policy", {"RoleName": n, "PolicyName": p, "PolicyDocument": json.dumps(d)},
                                  {"RoleName": n, "PolicyName": p})
        iam_stub.add_response("list_attached_role_policies", {"AttachedPolicies": []}, {"RoleName": n})
    for logical, prefix in [("aegis-sensitive-data", "documents/"), ("aegis-report-assets", "reports/"), ("aegis-cloudtrail-logs", None)]:
        n = NAMES[logical]
        s3_stub.add_response("get_bucket_tagging", {"TagSet": TAGS}, {"Bucket": n})
        if prefix:
            s3_stub.add_response("list_objects_v2", {"Contents": [{"Key": prefix + "a.json"}]}, {"Bucket": n, "Prefix": prefix})
        s3_stub.add_client_error("get_bucket_policy", "NoSuchBucketPolicy", expected_params={"Bucket": n})
    ddb_stub.add_response("describe_table", {"Table": {"TableName": "cust-tbl", "TableArn": lm.arn("aegis-customers")}},
                          {"TableName": "cust-tbl"})
    ddb_stub.add_response("list_tags_of_resource", {"Tags": TAGS}, {"ResourceArn": lm.arn("aegis-customers")})
    lam_stub.add_response("get_function", {"Configuration": {"FunctionName": "doc-fn", "FunctionArn": lm.arn("aegis-document-service"),
                                                             "Role": lm.arn("lab-lambda-role")}, "Tags": {"aegistwin": "lab"}},
                          {"FunctionName": "doc-fn"})
    lam_stub.add_client_error("get_policy", "ResourceNotFoundException", expected_params={"FunctionName": "doc-fn"})


def test_discovery_builds_normalized_environment():
    lm = lab()
    clients = {n: client(n) for n in ("iam", "s3", "dynamodb", "lambda", "organizations")}
    stubs = {n: Stubber(c) for n, c in clients.items()}
    _stub_discovery(stubs["iam"], stubs["s3"], stubs["dynamodb"], stubs["lambda"], lm)
    stubs["organizations"].add_client_error("list_policies_for_target", "AWSOrganizationsNotInUseException")
    for s in stubs.values():
        s.activate()
    env = AwsDiscovery(FakeSession(clients), lm, {"lab-reports-user": "AKIAREPORTSKEY000001"}).discover()
    for s in stubs.values():
        s.assert_no_pending_responses()
    assert env.mode == "aws" and len(env.identities) == 4 and len(env.resources) == 5
    assert env.identity("lab-reports-user").access_keys[0].designated is True
    assert env.resource("aegis-document-service").execution_role == "lab-lambda-role"
    assert env.identity("lab-reports-user").tags == {"aegistwin": "lab"}


def test_discovery_access_denied_is_failure_not_success():
    c = client("iam")
    with Stubber(c) as st:
        st.add_client_error("get_user", "AccessDenied", "not authorized")
        with pytest.raises(DiscoveryError):
            AwsDiscovery(FakeSession({"iam": c}), lab(), {}).discover()


def test_account_scps_are_paginated_and_do_not_claim_inherited_visibility():
    org = client("organizations")
    with Stubber(org) as stub:
        stub.add_response("list_policies_for_target", {"Policies": [], "NextToken": "next"},
                          {"TargetId": ACCT, "Filter": "SERVICE_CONTROL_POLICY"})
        stub.add_response("list_policies_for_target", {"Policies": []},
                          {"TargetId": ACCT, "Filter": "SERVICE_CONTROL_POLICY", "NextToken": "next"})
        policies, advisory, visibility = AwsDiscovery(FakeSession({"organizations": org}), lab(), {})._scps()
        stub.assert_no_pending_responses()
    assert policies == [] and visibility == "observed_only"
    assert "organizational-unit" in advisory and "unknown" in advisory


def test_discovery_keeps_aws_managed_full_access_policy():
    class Paginator:
        def paginate(self, **_kwargs):
            return [{"Policies": [{"Id": "p-FullAWSAccess", "Name": "FullAWSAccess", "AwsManaged": True}]}]
    class Org:
        def get_paginator(self, name):
            assert name == "list_policies_for_target"
            return Paginator()
        def describe_policy(self, PolicyId):
            assert PolicyId == "p-FullAWSAccess"
            return {"Policy": {"Content": json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})}}
    policies, advisory, visibility = AwsDiscovery(FakeSession({"organizations": Org()}), lab(), {})._scps()
    assert len(policies) == 1 and policies[0].name == "scp:FullAWSAccess"
    assert advisory and visibility == "observed_only"


# ---------------------------------------------------------------- remediation
def test_apply_changes_live_calls():
    iam = client("iam")
    ops = [ChangeOp(op="put_inline_policy", target="lab-reports-user", policy_name="aegistwin-containment-incident-1",
                    document={"Statement": [{"Effect": "Deny", "Action": ["s3:GetObject"], "Resource": ["arn:aws:s3:::sens-bkt/*"]}]}),
           ChangeOp(op="delete_inline_policy", target="lab-analytics-role", policy_name="x"),
           ChangeOp(op="set_access_key_status", target="lab-reports-user", access_key_id="AKIAREPORTSKEY000001", status="Inactive")]
    with Stubber(iam) as st:
        st.add_response("put_user_policy", {}, {"UserName": "r-user", "PolicyName": "aegistwin-containment-incident-1", "PolicyDocument": ANY})
        st.add_client_error("delete_role_policy", "NoSuchEntity", expected_params={"RoleName": "a-role", "PolicyName": "x"})
        st.add_response("update_access_key", {}, {"UserName": "r-user", "AccessKeyId": "AKIAREPORTSKEY000001", "Status": "Inactive"})
        res = AwsLab(settings(), session=FakeSession({"iam": iam})).apply_changes(ops, dry_run=False)
        st.assert_no_pending_responses()
    assert [r["status"] for r in res] == ["applied", "applied", "applied"]


def test_apply_changes_partial_failure_stops():
    iam = client("iam")
    ops = [ChangeOp(op="delete_inline_policy", target="lab-reports-user", policy_name="a"),
           ChangeOp(op="delete_inline_policy", target="lab-reports-user", policy_name="b"),
           ChangeOp(op="delete_inline_policy", target="lab-reports-user", policy_name="c")]
    with Stubber(iam) as st:
        st.add_response("delete_user_policy", {}, {"UserName": "r-user", "PolicyName": "a"})
        st.add_client_error("delete_user_policy", "AccessDenied", expected_params={"UserName": "r-user", "PolicyName": "b"})
        res = AwsLab(settings(), session=FakeSession({"iam": iam})).apply_changes(ops, dry_run=False)
    assert [r["status"] for r in res] == ["applied", "failed"]


def test_dry_run_makes_no_aws_calls():
    iam = client("iam")
    with Stubber(iam):  # any call would raise because no responses are queued
        res = AwsLab(settings(), session=FakeSession({"iam": iam})).apply_changes(
            [ChangeOp(op="delete_inline_policy", target="lab-reports-user", policy_name="a")], dry_run=True)
    assert res[0]["status"] == "dry_run"


def test_caller_account_check():
    sts = client("sts")
    with Stubber(sts) as st:
        st.add_response("get_caller_identity", {"Account": "999999999999", "Arn": "arn:aws:iam::999999999999:user/x", "UserId": "x"})
        from app.core.safety import SafetyError, validate_account

        with pytest.raises(SafetyError):
            validate_account(AwsLab(settings(), session=FakeSession({"sts": sts})))


# ---------------------------------------------------------------- probes / classification
def test_probe_classification_access_denied_and_network():
    s3 = client("s3")
    with Stubber(s3) as st:
        st.add_client_error("get_object", "AccessDenied", http_status_code=403)
        adapter = AwsLab(settings(), session=FakeSession({}), test_sessions={"lab-reports-user": FakeSession({"s3": s3})})
        r = adapter.probe({"kind": "s3_get", "principal": "lab-reports-user", "resource": "aegis-sensitive-data", "key": "documents/a.json"})
    assert r.outcome == "ACCESS_DENIED" and r.source == "aws-live"
    assert service_checks.classify_error(EndpointConnectionError(endpoint_url="https://x"))[0] == "NETWORK_ERROR"
    err = ClientError({"Error": {"Code": "InvalidClientTokenId"}}, "GetObject")
    assert service_checks.classify_error(err)[0] == "INVALID_CREDENTIAL"
    assert service_checks.classify_error(ClientError({"Error": {"Code": "ThrottlingException"}}, "X"))[0] == "THROTTLED"


def test_probe_without_test_profile_is_unknown_class():
    adapter = AwsLab(settings(), session=FakeSession({}), test_sessions={})
    r = adapter.probe({"kind": "invoke", "principal": "lab-document-user"})
    assert r.outcome == "NO_TEST_CREDENTIALS"


def test_document_service_invoke_validation():
    lam = client("lambda")
    payload = {"success": True, "customer_id": "CUST001", "customer_record": {"customer_id": "CUST001"}, "document": {}}
    from botocore.response import StreamingBody

    body = json.dumps(payload).encode()
    with Stubber(lam) as st:
        st.add_response("invoke", {"StatusCode": 200, "Payload": StreamingBody(io.BytesIO(body), len(body))})
        st.add_response("invoke", {"StatusCode": 200, "FunctionError": "Unhandled",
                                   "Payload": StreamingBody(io.BytesIO(b"{}"), 2)})
        ok = service_checks.invoke_document_service(lam, "doc-fn")
        bad = service_checks.invoke_document_service(lam, "doc-fn")
    assert ok["outcome"] == "ALLOWED" and bad["outcome"] == "FUNCTION_ERROR"


def test_controlled_service_probes_preserve_aws_request_ids():
    from botocore.response import StreamingBody

    s3, ddb, lam = client("s3"), client("dynamodb"), client("lambda")
    body = b"sample"
    payload = json.dumps({"success": True, "customer_id": "CUST001", "customer_record": {}, "document": {}}).encode()
    with Stubber(s3) as stub:
        stub.add_response("get_object", {"Body": StreamingBody(io.BytesIO(body), len(body)),
                                         "ResponseMetadata": {"RequestId": "s3-request"}})
        assert service_checks.s3_get(s3, "bucket", "key")["request_id"] == "s3-request"
    with Stubber(ddb) as stub:
        stub.add_response("get_item", {"Item": {}, "ResponseMetadata": {"RequestId": "ddb-request"}})
        assert service_checks.dynamodb_get(ddb, "table")["request_id"] == "ddb-request"
    with Stubber(lam) as stub:
        stub.add_response("invoke", {"StatusCode": 200, "Payload": StreamingBody(io.BytesIO(payload), len(payload)),
                                     "ResponseMetadata": {"RequestId": "lambda-request"}})
        assert service_checks.invoke_document_service(lam, "doc-fn")["request_id"] == "lambda-request"


# ---------------------------------------------------------------- events
def _envelope(account=ACCT, event_id="e1"):
    return json.dumps({"version": "0", "detail-type": "AWS API Call via CloudTrail", "source": "aws.s3", "account": account,
                       "detail": {"eventID": event_id, "eventName": "GetObject", "eventSource": "s3.amazonaws.com",
                                  "eventTime": "2026-11-30T10:00:00Z", "userIdentity": {"type": "IAMUser", "userName": "r-user"},
                                  "requestParameters": {"bucketName": "sens-bkt", "key": "documents/a.json"}}})


def test_parse_envelope():
    assert parse_envelope(_envelope(), ACCT)["eventID"] == "e1"
    with pytest.raises(EnvelopeError):
        parse_envelope(_envelope(account="999999999999"), ACCT)
    with pytest.raises(EnvelopeError):
        parse_envelope("not json", ACCT)


def test_sqs_consumer_deletes_after_processing_and_records_failures():
    sqs = client("sqs")
    handled, failures = [], []
    consumer = SqsConsumer(sqs, "https://sqs/q", ACCT, handled.extend, lambda m, r: failures.append(m), {}, wait_seconds=0)
    with Stubber(sqs) as st:
        st.add_response("receive_message", {"Messages": [
            {"MessageId": "m1", "ReceiptHandle": "h1", "Body": _envelope()},
            {"MessageId": "m2", "ReceiptHandle": "h2", "Body": "garbage"}]},
            {"QueueUrl": "https://sqs/q", "MaxNumberOfMessages": 10, "WaitTimeSeconds": 0})
        st.add_response("delete_message", {}, {"QueueUrl": "https://sqs/q", "ReceiptHandle": "h1"})
        st.add_response("delete_message", {}, {"QueueUrl": "https://sqs/q", "ReceiptHandle": "h2"})
        assert consumer.poll_once() == 2
        st.assert_no_pending_responses()
    assert len(handled) == 1 and failures == ["m2"]


def test_sqs_consumer_keeps_messages_on_temporary_failure():
    sqs = client("sqs")

    def fail(_):
        raise RuntimeError("database locked")
    consumer = SqsConsumer(sqs, "https://sqs/q", ACCT, fail, lambda m, r: None, {}, wait_seconds=0)
    with Stubber(sqs) as st:
        st.add_response("receive_message", {"Messages": [{"MessageId": "m1", "ReceiptHandle": "h1", "Body": _envelope()}]})
        with pytest.raises(RuntimeError):
            consumer.poll_once()
        st.assert_no_pending_responses()  # no delete_message was called


def test_aws_mode_rejects_incomplete_configuration():
    from app.config import ConfigError

    with pytest.raises(ConfigError):
        Settings(mode="aws", allowed_account_id="").validate()
