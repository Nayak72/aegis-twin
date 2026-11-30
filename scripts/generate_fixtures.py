"""Generate deterministic fixture files (baseline environment, scenarios, CloudTrail-format events).

Event and scenario files use ${placeholders} rendered at replay time with the
active lab map, so the same prerecorded datasets work in fixture and AWS mode.
Run:  python scripts/generate_fixtures.py
"""
from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.core.lab_model import LabMap, build_baseline_environment  # noqa: E402

FIX = ROOT / "data" / "fixtures"
EVT = ROOT / "data" / "events"
NS = uuid.UUID("6f1c6a52-6c55-4b5e-9a57-ae0150000000")

LAB = {
    "account_id": "111122223333",
    "region": "us-east-1",
    "names": {
        "lab-reports-user": "aegistwin-lab-reports-user",
        "lab-document-user": "aegistwin-lab-document-user",
        "lab-analytics-role": "aegistwin-lab-analytics-role",
        "lab-lambda-role": "aegistwin-lab-lambda-role",
        "aegis-sensitive-data": "aegistwin-lab-sensitive-data-fx01",
        "aegis-report-assets": "aegistwin-lab-report-assets-fx01",
        "aegis-cloudtrail-logs": "aegistwin-lab-cloudtrail-logs-fx01",
        "aegis-customers": "aegistwin-lab-customers",
        "aegis-document-service": "aegistwin-lab-document-service",
    },
    "operator_names": ["aegistwin-lab-operator", "aegistwin-provisioner"],
    "designated_keys": {"lab-reports-user": "AKIAFIXTUREREPORTS01", "lab-document-user": "AKIAFIXTUREDOCUMENT1"},
}

OFFICE_IP = "10.20.0.15"
SUSPICIOUS_IP = "203.0.113.45"  # RFC 5737 documentation range
FUNCTION_ARN = "arn:aws:lambda:${region}:${account}:function:${function}"


def user_identity(kind: str) -> dict:
    if kind == "reports":
        return {"type": "IAMUser", "principalId": "AIDAFIXTUREREPORTS", "arn": "arn:aws:iam::${account}:user/${reports_user}",
                "accountId": "${account}", "accessKeyId": "AKIAFIXTUREREPORTS01", "userName": "${reports_user}"}
    if kind == "document":
        return {"type": "IAMUser", "principalId": "AIDAFIXTUREDOCUMENT", "arn": "arn:aws:iam::${account}:user/${document_user}",
                "accountId": "${account}", "accessKeyId": "AKIAFIXTUREDOCUMENT1", "userName": "${document_user}"}
    if kind == "operator":
        return {"type": "IAMUser", "principalId": "AIDAFIXTUREOPERATOR", "arn": "arn:aws:iam::${account}:user/aegistwin-lab-operator",
                "accountId": "${account}", "accessKeyId": "AKIAFIXTUREOPERATOR1", "userName": "aegistwin-lab-operator"}
    if kind == "lambda":
        return {"type": "AssumedRole", "principalId": "AROAFIXTURELAMBDA:${function}",
                "arn": "arn:aws:sts::${account}:assumed-role/${lambda_role}/${function}", "accountId": "${account}",
                "accessKeyId": "ASIAFIXTURELAMBDA001",
                "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::${account}:role/${lambda_role}",
                                                     "userName": "${lambda_role}"}}}
    if kind == "analytics-session":
        return {"type": "AssumedRole", "principalId": "AROAFIXTUREANALYTICS:reports-session",
                "arn": "arn:aws:sts::${account}:assumed-role/${analytics_role}/reports-session", "accountId": "${account}",
                "accessKeyId": "ASIAFIXTURESESSION01",
                "sessionContext": {"sessionIssuer": {"type": "Role", "arn": "arn:aws:iam::${account}:role/${analytics_role}",
                                                     "userName": "${analytics_role}"}}}
    raise ValueError(kind)


class Builder:
    def __init__(self, dataset: str):
        self.dataset = dataset
        self.records: list[dict] = []

    def add(self, offset: int, who: str, source: str, name: str, params: dict | None = None, ip: str = OFFICE_IP,
            error: str | None = None, response: dict | None = None, resources: list | None = None, category="Data",
            read_only=True):
        n = len(self.records)
        rec = {
            "eventVersion": "1.09", "_offset_seconds": offset, "userIdentity": user_identity(who),
            "eventTime": f"OFFSET+{offset}", "eventSource": source, "eventName": name, "awsRegion": "${region}",
            "sourceIPAddress": ip if who not in ("lambda",) else "lambda.amazonaws.com",
            "userAgent": "aegistwin-lab-client/1.0" if who != "lambda" else "Boto3/lambda",
            "requestParameters": params or {}, "responseElements": response,
            "eventID": str(uuid.uuid5(NS, f"{self.dataset}-{n}")), "readOnly": read_only, "eventType": "AwsApiCall",
            "eventCategory": category, "recipientAccountId": "${account}", "resources": resources or [],
        }
        if error:
            rec["errorCode"] = error
            rec["errorMessage"] = "User is not authorized to perform this operation (fixture)"
        self.records.append(rec)

    def s3_get(self, offset, who, bucket_ph, key, ip=OFFICE_IP, error=None):
        self.add(offset, who, "s3.amazonaws.com", "GetObject", {"bucketName": "${" + bucket_ph + "}", "key": key}, ip, error,
                 resources=[{"type": "AWS::S3::Object", "ARN": "arn:aws:s3:::${" + bucket_ph + "}/" + key}])

    def ddb(self, offset, who, name, ip=OFFICE_IP, error=None, cust="CUST001"):
        params = {"tableName": "${table}"}
        if name == "GetItem":
            params["key"] = {"customer_id": cust}
        self.add(offset, who, "dynamodb.amazonaws.com", name, params, ip, error,
                 resources=[{"type": "AWS::DynamoDB::Table", "ARN": "arn:aws:dynamodb:${region}:${account}:table/${table}"}])

    def invoke(self, offset, who, ip=OFFICE_IP, error=None):
        self.add(offset, who, "lambda.amazonaws.com", "Invoke", {"functionName": FUNCTION_ARN}, ip, error,
                 resources=[{"type": "AWS::Lambda::Function", "ARN": FUNCTION_ARN}], read_only=False)

    def lambda_reads(self, offset, cust_n):
        cust = f"CUST{cust_n:03d}"
        self.ddb(offset, "lambda", "GetItem", cust=cust)
        if cust_n <= 5:
            self.s3_get(offset, "lambda", "sensitive_bucket", f"documents/customer{cust_n:03d}.json")

    def put_policy(self, offset, policy_name, document):
        self.add(offset, "operator", "iam.amazonaws.com", "PutUserPolicy",
                 {"userName": "${reports_user}", "policyName": policy_name, "policyDocument": json.dumps(document)},
                 OFFICE_IP, category="Management", read_only=False)

    def write(self, description: str, labels: dict):
        out = {"dataset": self.dataset, "description": description, "labels": labels,
               "note": "Synthetic CloudTrail-format records. ${...} placeholders and OFFSET+n times are rendered at replay.",
               "records": self.records}
        (EVT / f"{self.dataset}_events.json").write_text(json.dumps(out, indent=2), encoding="utf-8")


SCENARIO_POLICIES = {
    "excessive_s3_access": ("aegistwin-scenario-excessive-s3", {"Version": "2012-10-17", "Statement": [
        {"Sid": "ScenarioExcessiveS3", "Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": ["arn:aws:s3:::${sensitive_bucket}", "arn:aws:s3:::${sensitive_bucket}/*"]}]}),
    "risky_role_assumption": ("aegistwin-scenario-assume-analytics", {"Version": "2012-10-17", "Statement": [
        {"Sid": "ScenarioAssumeAnalytics", "Effect": "Allow", "Action": ["sts:AssumeRole"],
         "Resource": "arn:aws:iam::${account}:role/${analytics_role}"}]}),
    "unauthorized_lambda_permission": ("aegistwin-scenario-lambda-invoke", {"Version": "2012-10-17", "Statement": [
        {"Sid": "ScenarioInvokeDocumentService", "Effect": "Allow", "Action": ["lambda:InvokeFunction"],
         "Resource": FUNCTION_ARN}]}),
}


def main() -> None:
    FIX.mkdir(parents=True, exist_ok=True)
    EVT.mkdir(parents=True, exist_ok=True)
    lab = LabMap(LAB["account_id"], LAB["region"], LAB["names"], LAB["operator_names"])
    env = build_baseline_environment(lab, LAB["designated_keys"], "fixture")
    baseline = {"description": "Fixture discovery snapshot of the approved AegisTwin lab baseline (synthetic account 111122223333).",
                "lab": {k: LAB[k] for k in ("account_id", "region", "names", "operator_names", "designated_keys")},
                "environment": env.model_dump(mode="json")}
    (FIX / "baseline.json").write_text(json.dumps(baseline, indent=2), encoding="utf-8")

    # ---- normal activity (evaluation case, not a scenario)
    b = Builder("normal")
    b.add(0, "operator", "sts.amazonaws.com", "GetCallerIdentity", {}, category="Management")
    for i, off in enumerate([5, 40, 95]):
        b.s3_get(off, "reports", "report_bucket", f"reports/report-2026-0{i + 1}.csv")
    for i, off in enumerate([20, 70]):
        b.invoke(off, "document")
        b.lambda_reads(off + 1, i + 1)
    b.write("Normal legitimate activity: report reads and occasional Document Service calls.", {"expect_incident": False})

    # ---- scenario 1
    b = Builder("scenario_1")
    name, doc = SCENARIO_POLICIES["excessive_s3_access"]
    b.put_policy(0, name, doc)
    b.s3_get(30, "reports", "report_bucket", "reports/report-2026-01.csv")
    b.add(60, "reports", "s3.amazonaws.com", "ListObjects", {"bucketName": "${sensitive_bucket}"}, SUSPICIOUS_IP,
          resources=[{"type": "AWS::S3::Bucket", "ARN": "arn:aws:s3:::${sensitive_bucket}"}])
    for i in range(1, 4):
        b.s3_get(62 + i * 3, "reports", "sensitive_bucket", f"documents/customer{i:03d}.json", SUSPICIOUS_IP)
    b.write("Reporting identity with excessive S3 permission reads synthetic sensitive documents.",
            {"expect_incident": True, "scenario_id": "excessive_s3_access"})

    # ---- scenario 2
    b = Builder("scenario_2")
    name, doc = SCENARIO_POLICIES["risky_role_assumption"]
    b.put_policy(0, name, doc)
    b.add(40, "reports", "sts.amazonaws.com", "AssumeRole",
          {"roleArn": "arn:aws:iam::${account}:role/${analytics_role}", "roleSessionName": "reports-session", "durationSeconds": 3600},
          SUSPICIOUS_IP, response={"credentials": {"accessKeyId": "ASIAFIXTURESESSION01", "sessionToken": "fixture-token-redacted",
                                                   "expiration": "OFFSET+3640"},
                                   "assumedRoleUser": {"arn": "arn:aws:sts::${account}:assumed-role/${analytics_role}/reports-session"}},
          category="Management", read_only=True)
    b.ddb(50, "analytics-session", "GetItem", SUSPICIOUS_IP, cust="CUST001")
    b.ddb(53, "analytics-session", "GetItem", SUSPICIOUS_IP, cust="CUST002")
    b.ddb(56, "analytics-session", "Query", SUSPICIOUS_IP)
    b.ddb(59, "analytics-session", "Scan", SUSPICIOUS_IP, error="AccessDenied")
    b.write("Reporting identity assumes the analytics role and reads synthetic customer records.",
            {"expect_incident": True, "scenario_id": "risky_role_assumption"})

    # ---- scenario 3
    b = Builder("scenario_3")
    name, doc = SCENARIO_POLICIES["unauthorized_lambda_permission"]
    b.put_policy(0, name, doc)
    for i, off in enumerate([45, 55, 65]):
        b.invoke(off, "reports", SUSPICIOUS_IP)
        b.lambda_reads(off + 1, i + 1)
    b.write("Policy deviation lets the reporting identity invoke the Document Service Lambda.",
            {"expect_incident": True, "scenario_id": "unauthorized_lambda_permission"})

    # ---- scenario 4
    b = Builder("scenario_4")
    for i in range(15):
        off = 10 + i * 3
        b.invoke(off, "document", OFFICE_IP)
        b.lambda_reads(off + 1, (i % 10) + 1)
    b.write("Legitimate Document identity performs an abnormal burst of Document Service calls.",
            {"expect_incident": True, "scenario_id": "abnormal_data_collection"})

    scenarios = [
        ("scenario_1", "excessive_s3_access", 1, "Compromised credential and excessive S3 access",
         "The reporting identity is treated as potentially compromised. A controlled excessive-permission policy allows it to read "
         "dummy sensitive S3 documents beyond its reporting responsibilities.", "lab-reports-user", ["aegis-sensitive-data"],
         "Further access to the sensitive bucket is blocked; Reporting Service stays functional with targeted restoration."),
        ("scenario_2", "risky_role_assumption", 2, "Risky role assumption and DynamoDB exposure",
         "A controlled policy lets the reporting identity assume the analytics role, which can read dummy DynamoDB records. "
         "A role session is issued and used before containment.", "lab-reports-user", ["aegis-customers"],
         "New unauthorized assumption and access through the known existing session are both blocked."),
        ("scenario_3", "unauthorized_lambda_permission", 3, "Unauthorized policy modification and Lambda access",
         "A controlled policy deviation grants the reporting identity permission to invoke the Document Service Lambda, which "
         "returns dummy sensitive documents and customer records.", "lab-reports-user", ["aegis-sensitive-data", "aegis-customers"],
         "Unauthorized Lambda invocation is denied while Document and Reporting services remain operational."),
        ("scenario_4", "abnormal_data_collection", 4, "Abnormal legitimate data collection",
         "The Document identity legitimately may invoke the Lambda, but performs an abnormal burst of retrievals. Full "
         "containment requires disrupting the legitimate Document Service.", "lab-document-user",
         ["aegis-sensitive-data", "aegis-customers"],
         "Further dangerous access is prevented, at the cost of temporary Document Service unavailability."),
    ]
    for fname, sid, num, title, desc, affected, targets, expected in scenarios:
        ops = []
        if sid in SCENARIO_POLICIES:
            pname, pdoc = SCENARIO_POLICIES[sid]
            ops.append({"op": "put_inline_policy", "target": "lab-reports-user", "policy_name": pname, "document": pdoc,
                        "description": "Controlled scenario deviation (lab only)"})
        activity = {
            "excessive_s3_access": [{"identity": "reports", "call": "s3_get_object", "resource": "aegis-sensitive-data",
                                     "keys": ["documents/customer001.json", "documents/customer002.json"]}],
            "risky_role_assumption": [{"identity": "reports", "call": "assume_role_then_get_item", "role": "lab-analytics-role",
                                       "customer_ids": ["CUST001", "CUST002"]}],
            "unauthorized_lambda_permission": [{"identity": "reports", "call": "invoke_lambda", "customer_ids": ["CUST001", "CUST002", "CUST003"]}],
            "abnormal_data_collection": [{"identity": "document", "call": "invoke_lambda",
                                          "customer_ids": [f"CUST{(i % 10) + 1:03d}" for i in range(15)]}],
        }[sid]
        data = {"id": sid, "number": num, "title": title, "description": desc, "affected_identity": affected,
                "critical_targets": targets, "expected_result": expected, "setup_operations": ops,
                "events_file": f"{fname}_events.json", "aws_activity": activity}
        (FIX / f"{fname}.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    print("fixtures written")


if __name__ == "__main__":
    main()
