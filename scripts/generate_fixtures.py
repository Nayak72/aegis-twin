"""Generate deterministic GCP fixture files (baseline, 4 scenarios, Cloud Logging LogEntry events & evaluation set).

Run: python scripts/generate_fixtures.py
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
NS = uuid.UUID("9c3e1421-5d1a-4b1e-9a88-ae0260000000")

LAB = {
    "project_id": "aegistwin-fixture-lab",
    "project_number": "100000000001",
    "region": "us-central1",
    "names": {
        "controller": "aegistwin-controller",
        "reports": "aegistwin-reports",
        "document": "aegistwin-document",
        "analytics": "aegistwin-analytics",
        "document-caller": "aegistwin-document-caller",
        "sensitive-bucket": "aegistwin-sensitive-fx01",
        "report-bucket": "aegistwin-reports-fx01",
        "firestore-db": "(default)",
        "document-service": "aegistwin-document-service",
        "document-service-url": "https://aegistwin-document-service-fx01.a.run.app",
    },
    "operator_names": ["aegistwin-lab-operator", "aegistwin-provisioner"],
    "operator_principals": ["aegistwin-controller@aegistwin-fixture-lab.iam.gserviceaccount.com"],
}

OFFICE_IP = "10.20.0.15"
SUSPICIOUS_IP = "203.0.113.45"


def _sa(logical: str) -> str:
    return {
        "controller": "${controller_sa_email}",
        "reports": "${reports_sa_email}",
        "document": "${document_sa_email}",
        "analytics": "${analytics_sa_email}",
        "document-caller": "${document_caller_sa_email}",
    }[logical]


class GcpEventBuilder:
    def __init__(self, dataset: str):
        self.dataset = dataset
        self.records: list[dict] = []

    def _insert_id(self) -> str:
        return f"fx-{self.dataset}-{len(self.records):04d}-{uuid.uuid5(NS, f'{self.dataset}-{len(self.records)}').hex[:8]}"

    def add_audit(
        self,
        offset: int,
        who: str,
        service_name: str,
        method_name: str,
        permission: str,
        res_type: str,
        res_labels: dict[str, str],
        res_name: str,
        *,
        ip: str = OFFICE_IP,
        denied: bool = False,
        deltas: list[dict] | None = None,
        delegation_first_party: str | None = None,
        token_ref: str | None = None,
        used_token_ref: str | None = None,
        token_exp_offset: int | None = None,
        user_agent: str = "aegistwin-gcp-client/2.0",
    ) -> None:
        auth_info: dict = {"principalEmail": _sa(who)}
        if delegation_first_party:
            auth_info["serviceAccountDelegationInfo"] = [
                {"firstPartyPrincipal": {"principalEmail": _sa(delegation_first_party)}}
            ]
        proto: dict = {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "serviceName": service_name,
            "methodName": method_name,
            "resourceName": res_name,
            "authenticationInfo": auth_info,
            "authorizationInfo": [{"resource": res_name, "permission": permission, "granted": not denied}],
            "requestMetadata": {"callerIp": ip, "callerSuppliedUserAgent": user_agent},
            "status": {"code": 7, "message": "PERMISSION_DENIED"} if denied else {"code": 0},
        }
        if deltas:
            proto["serviceData"] = {"policyDelta": {"bindingDeltas": deltas}}
        if token_exp_offset is not None:
            proto["response"] = {"expireTime": f"OFFSET+{token_exp_offset}"}

        rec: dict = {
            "_offset_seconds": offset,
            "logName": f"projects/${{project_id}}/logs/cloudaudit.googleapis.com%2Fdata_access"
            if not deltas and service_name != "iam.googleapis.com"
            else "projects/${project_id}/logs/cloudaudit.googleapis.com%2Factivity",
            "insertId": self._insert_id(),
            "timestamp": f"OFFSET+{offset}",
            "resource": {"type": res_type, "labels": {"project_id": "${project_id}", **res_labels}},
            "protoPayload": proto,
        }
        if token_ref:
            rec["_token_ref"] = token_ref
        if used_token_ref:
            rec["_used_token_ref"] = used_token_ref
        self.records.append(rec)

    def add_cloud_run_invoke(
        self,
        offset: int,
        caller: str,
        customer_id: str,
        *,
        ip: str = OFFICE_IP,
        denied: bool = False,
        corr_id: str | None = None,
    ) -> None:
        cid = corr_id or f"corr-{self.dataset}-{len(self.records)}"
        self.records.append(
            {
                "_offset_seconds": offset,
                "logName": "projects/${project_id}/logs/run.googleapis.com%2Frequests",
                "insertId": self._insert_id(),
                "timestamp": f"OFFSET+{offset}",
                "trace": f"projects/${{project_id}}/traces/{cid}",
                "resource": {
                    "type": "cloud_run_revision",
                    "labels": {"project_id": "${project_id}", "service_name": "${document_service}", "location": "${region}"},
                },
                "httpRequest": {"requestMethod": "POST", "status": 403 if denied else 200, "remoteIp": ip},
                "jsonPayload": {
                    "service": "document_service",
                    "event": "document_service.process",
                    "customer_id": customer_id,
                    "correlation_id": cid,
                    "authenticated_principal": _sa(caller),
                    "status_code": 403 if denied else 200,
                },
            }
        )

    def gcs_get(self, offset: int, who: str, bucket_ph: str, key: str, ip: str = OFFICE_IP, denied: bool = False) -> None:
        self.add_audit(
            offset,
            who,
            "storage.googleapis.com",
            "storage.objects.get",
            "storage.objects.get",
            "gcs_bucket",
            {"bucket_name": "${" + bucket_ph + "}", "location": "${region}"},
            f"projects/_/buckets/${{{bucket_ph}}}/objects/{key}",
            ip=ip,
            denied=denied,
        )

    def firestore_get(
        self,
        offset: int,
        who: str,
        customer_id: str,
        ip: str = OFFICE_IP,
        denied: bool = False,
        delegation_from: str | None = None,
        used_token_ref: str | None = None,
    ) -> None:
        self.add_audit(
            offset,
            who,
            "firestore.googleapis.com",
            "google.firestore.v1.Firestore.GetDocument",
            "datastore.entities.get",
            "audited_resource",
            {"database_id": "${firestore_db}"},
            f"projects/${{project_id}}/databases/${{firestore_db}}/documents/customers/{customer_id}",
            ip=ip,
            denied=denied,
            delegation_first_party=delegation_from,
            used_token_ref=used_token_ref,
        )

    def downstream_doc_reads(self, offset: int, cust_n: int) -> None:
        cust = f"CUST{cust_n:03d}"
        self.firestore_get(offset, "document", cust, ip=OFFICE_IP)
        if cust_n <= 5:
            self.gcs_get(offset, "document", "sensitive_bucket", f"documents/customer{cust_n:03d}.json", ip=OFFICE_IP)

    def set_iam_policy(self, offset: int, target_res_type: str, res_labels: dict, res_name: str, role: str, member: str) -> None:
        self.add_audit(
            offset,
            "controller",
            "cloudresourcemanager.googleapis.com" if target_res_type == "audited_resource" else "storage.googleapis.com",
            "SetIamPolicy",
            "resourcemanager.projects.setIamPolicy",
            target_res_type,
            res_labels,
            res_name,
            deltas=[{"action": "ADD", "role": role, "member": member}],
        )

    def write(self, filename: str, description: str, labels: dict) -> None:
        out = {
            "dataset": self.dataset,
            "provider": "gcp",
            "description": description,
            "labels": labels,
            "note": "Synthetic GCP Cloud Audit Log / Cloud Run records. ${...} placeholders rendered per active LabMap.",
            "records": self.records,
        }
        (EVT / filename).write_text(json.dumps(out, indent=2), encoding="utf-8")


def main() -> None:
    FIX.mkdir(parents=True, exist_ok=True)
    EVT.mkdir(parents=True, exist_ok=True)

    lab = LabMap(
        project_id=LAB["project_id"],
        project_number=LAB["project_number"],
        region=LAB["region"],
        names=LAB["names"],
        operator_names=LAB["operator_names"],
        operator_principals=set(LAB["operator_principals"]),
    )
    env = build_baseline_environment(lab, mode="fixture")
    baseline = {
        "description": "Fixture discovery snapshot of the approved AegisTwin GCP laboratory baseline.",
        "provider": "gcp",
        "lab": LAB,
        "environment": env.model_dump(mode="json"),
    }
    (FIX / "baseline.json").write_text(json.dumps(baseline, indent=2), encoding="utf-8")

    # ---- normal legitimate GCP activity
    b = GcpEventBuilder("normal")
    for i, off in enumerate([5, 40, 95]):
        b.gcs_get(off, "reports", "report_bucket", f"reports/report-2026-0{i + 1}.csv")
    for i, off in enumerate([20, 70]):
        b.add_cloud_run_invoke(off, "document-caller", f"CUST00{i + 1}")
        b.downstream_doc_reads(off + 1, i + 1)
    b.write("normal_events.json", "Benign GCP baseline traffic: report reads and normal Document Service calls.", {"expect_incident": False})

    # ---- Scenario 1: excessive_storage_access
    b = GcpEventBuilder("scenario_1")
    b.set_iam_policy(
        0,
        "gcs_bucket",
        {"bucket_name": "${sensitive_bucket}"},
        "//storage.googleapis.com/projects/_/buckets/${sensitive_bucket}",
        "roles/storage.objectViewer",
        "serviceAccount:${reports_sa_email}",
    )
    b.gcs_get(20, "reports", "report_bucket", "reports/report-2026-01.csv", ip=OFFICE_IP)
    b.add_audit(
        40,
        "reports",
        "storage.googleapis.com",
        "storage.objects.list",
        "storage.objects.list",
        "gcs_bucket",
        {"bucket_name": "${sensitive_bucket}", "location": "${region}"},
        "projects/_/buckets/${sensitive_bucket}",
        ip=SUSPICIOUS_IP,
    )
    for i in range(1, 4):
        b.gcs_get(45 + i * 3, "reports", "sensitive_bucket", f"documents/customer{i:03d}.json", ip=SUSPICIOUS_IP)
    b.write("scenario_1_events.json", "Reporting service account reads sensitive GCS objects after excessive role grant.", {"expect_incident": True, "scenario_id": "excessive_storage_access"})

    # ---- Scenario 2: risky_service_account_impersonation
    b = GcpEventBuilder("scenario_2")
    b.set_iam_policy(
        0,
        "service_account",
        {"email_id": "${analytics_sa_email}"},
        "projects/${project_id}/serviceAccounts/${analytics_sa_email}",
        "roles/iam.serviceAccountTokenCreator",
        "serviceAccount:${reports_sa_email}",
    )
    b.add_audit(
        35,
        "reports",
        "iamcredentials.googleapis.com",
        "GenerateAccessToken",
        "iam.serviceAccounts.getAccessToken",
        "service_account",
        {"email_id": "${analytics_sa_email}"},
        "projects/${project_id}/serviceAccounts/${analytics_sa_email}",
        ip=SUSPICIOUS_IP,
        token_ref="imp-fx-token-01",
        token_exp_offset=75,
    )
    b.firestore_get(45, "analytics", "CUST001", ip=SUSPICIOUS_IP, delegation_from="reports", used_token_ref="imp-fx-token-01")
    b.firestore_get(50, "analytics", "CUST002", ip=SUSPICIOUS_IP, delegation_from="reports", used_token_ref="imp-fx-token-01")
    b.write("scenario_2_events.json", "Reporting identity impersonates analytics SA to mint token and read Firestore.", {"expect_incident": True, "scenario_id": "risky_service_account_impersonation"})

    # ---- Scenario 3: unauthorized_cloud_run_invocation
    b = GcpEventBuilder("scenario_3")
    b.set_iam_policy(
        0,
        "cloud_run_revision",
        {"service_name": "${document_service}", "location": "${region}"},
        "//run.googleapis.com/projects/${project_id}/locations/${region}/services/${document_service}",
        "roles/run.invoker",
        "serviceAccount:${reports_sa_email}",
    )
    for i, off in enumerate([40, 50, 60]):
        b.add_cloud_run_invoke(off, "reports", f"CUST00{i + 1}", ip=SUSPICIOUS_IP)
        b.downstream_doc_reads(off + 1, i + 1)
    b.write("scenario_3_events.json", "Unauthorized Cloud Run invoker binding lets reports SA invoke Document Service.", {"expect_incident": True, "scenario_id": "unauthorized_cloud_run_invocation"})

    # ---- Scenario 4: abnormal_data_collection
    b = GcpEventBuilder("scenario_4")
    for i in range(15):
        off = 10 + i * 3
        cust = f"CUST{(i % 10) + 1:03d}"
        b.add_cloud_run_invoke(off, "document-caller", cust, ip=OFFICE_IP)
        b.downstream_doc_reads(off + 1, (i % 10) + 1)
    b.write("scenario_4_events.json", "Authorized document-caller SA generates an abnormal retrieval burst.", {"expect_incident": True, "scenario_id": "abnormal_data_collection"})

    # ---- Labeled evaluation suite including benign & ambiguous cases
    eval_cases = []
    # Case E1: benign admin maintenance (should NOT fire attacker incident)
    b_benign = GcpEventBuilder("eval_benign")
    b_benign.gcs_get(10, "reports", "report_bucket", "reports/report-2026-01.csv", ip=OFFICE_IP)
    b_benign.add_cloud_run_invoke(20, "document-caller", "CUST001", ip=OFFICE_IP)
    b_benign.downstream_doc_reads(21, 1)
    eval_cases.append({"case_id": "benign_normal_ops", "label": "benign", "expected_incident": False, "records": b_benign.records})

    # Case E2: denied outside-CIDR probe burst (ambiguous / blocked reconnaissance -> should detect suspicious burst)
    b_ambig = GcpEventBuilder("eval_ambiguous")
    for k in range(6):
        b_ambig.gcs_get(10 + k * 2, "reports", "sensitive_bucket", "documents/customer001.json", ip="198.51.100.22", denied=True)
    eval_cases.append({"case_id": "ambiguous_denied_recon", "label": "suspicious", "expected_incident": True, "records": b_ambig.records})

    (EVT / "evaluation_gcp.json").write_text(json.dumps({"provider": "gcp", "cases": eval_cases}, indent=2), encoding="utf-8")

    scenario_specs = [
        (
            "scenario_1",
            "excessive_storage_access",
            1,
            "Excessive Cloud Storage access",
            "A bounded IAM deviation grants the reporting service account storage.objectViewer on the sensitive Cloud Storage bucket beyond its reporting duties.",
            "reports",
            ["sensitive-bucket"],
            "Unauthorized sensitive bucket access is removed; Reporting Service stays functional with 0% disruption.",
            [
                {
                    "op": "add_iam_binding_member",
                    "target": "sensitive-bucket",
                    "target_type": "bucket",
                    "resource_name": "//storage.googleapis.com/projects/_/buckets/${sensitive_bucket}",
                    "role": "roles/storage.objectViewer",
                    "member": "serviceAccount:${reports_sa_email}",
                    "description": "Controlled scenario deviation granting sensitive-bucket read to reports SA",
                }
            ],
            [{"identity": "reports", "call": "gcs_get_object", "resource": "sensitive-bucket", "keys": ["documents/customer001.json", "documents/customer002.json"]}],
            ["policy_deviation", "unexpected_resource_access", "critical_data_access"],
            "Restore approved bucket IAM bindings and confirm sensitive objects are denied to reports SA.",
        ),
        (
            "scenario_2",
            "risky_service_account_impersonation",
            2,
            "Risky service account impersonation",
            "The reporting identity is granted Token Creator on the analytics service account, mints a short-lived access token, and accesses synthetic Firestore customer records.",
            "reports",
            ["firestore-db"],
            "New impersonation attempts and access through remaining unexpired tokens are contained while legitimate services stay operational.",
            [
                {
                    "op": "add_iam_binding_member",
                    "target": "analytics",
                    "target_type": "service_account",
                    "resource_name": "projects/${project_id}/serviceAccounts/${analytics_sa_email}",
                    "role": "roles/iam.serviceAccountTokenCreator",
                    "member": "serviceAccount:${reports_sa_email}",
                    "description": "Controlled scenario deviation allowing reports SA to impersonate analytics SA",
                }
            ],
            [{"identity": "reports", "call": "impersonate_then_firestore_get", "target_sa": "analytics", "customer_ids": ["CUST001", "CUST002"]}],
            ["policy_deviation", "unexpected_impersonation", "critical_data_access"],
            "Remove Token Creator binding and maintain temporary protection until known impersonated tokens expire.",
        ),
        (
            "scenario_3",
            "unauthorized_cloud_run_invocation",
            3,
            "Unauthorized Cloud Run invocation",
            "An unauthorized run.invoker binding allows the reporting identity to invoke the private Cloud Run Document Service, exposing downstream Firestore and Cloud Storage records.",
            "reports",
            ["sensitive-bucket", "firestore-db"],
            "Unauthorized Cloud Run invocation is blocked while Document Service and Reporting Service remain operational.",
            [
                {
                    "op": "add_iam_binding_member",
                    "target": "document-service",
                    "target_type": "cloud_run",
                    "resource_name": "//run.googleapis.com/projects/${project_id}/locations/${region}/services/${document_service}",
                    "role": "roles/run.invoker",
                    "member": "serviceAccount:${reports_sa_email}",
                    "description": "Controlled scenario deviation granting Cloud Run invoker access to reports SA",
                }
            ],
            [{"identity": "reports", "call": "cloud_run_invoke", "customer_ids": ["CUST001", "CUST002", "CUST003"]}],
            ["policy_deviation", "unexpected_resource_access", "critical_data_access"],
            "Restore approved Cloud Run invoker IAM policy and verify authorized caller succeeds.",
        ),
        (
            "scenario_4",
            "abnormal_data_collection",
            4,
            "Abnormal legitimate data collection",
            "The authorized Document Caller identity performs an abnormal burst of private Cloud Run invocations without any IAM deviation. Full containment disrupts the 80%-weighted Document Service.",
            "document-caller",
            ["sensitive-bucket", "firestore-db"],
            "Suspicious collection path is contained, with measured 80% business-service disruption on the Document Service path.",
            [],
            [{"identity": "document-caller", "call": "cloud_run_invoke", "customer_ids": [f"CUST{(i % 10) + 1:03d}" for i in range(15)]}],
            ["request_burst", "unexpected_identity_behavior", "critical_data_access"],
            "Restore Document Caller IAM access or re-enable SA to restore 100% baseline service availability.",
        ),
    ]
    for fname, sid, num, title, desc, affected, targets, expected, ops, activity, ev_cats, reset_req in scenario_specs:
        payload = {
            "id": sid,
            "number": num,
            "title": title,
            "description": desc,
            "affected_identity": affected,
            "critical_targets": targets,
            "expected_result": expected,
            "setup_operations": ops,
            "events_file": f"{fname}_events.json",
            "controlled_activity": activity,
            "expected_evidence_categories": ev_cats,
            "reset_requirements": reset_req,
        }
        (FIX / f"{fname}.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print("GCP fixtures written cleanly")


if __name__ == "__main__":
    main()
