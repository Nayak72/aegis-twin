"""Firebase Spark canonical lab topology, synthetic baseline, and fixture/live mappings."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

from ..schemas import (
    DocumentServicePolicy,
    Environment,
    FirestoreRule,
    Identity,
    Resource,
    SecurityRulesPolicy,
    Service,
    ServiceRequirement,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = REPO_ROOT / "data"
LAB_DIR = REPO_ROOT / "lab"

IDENTITY_IDS = ["controller", "reports", "document", "analytics", "document-caller"]
RESOURCE_IDS = ["reporting-assets", "sensitive-documents", "customer-records", "document-service"]
PROTECTED_IDENTITIES = {"controller", "document"}
REMEDIABLE_IDENTITIES = {"reports", "analytics", "document-caller"}
REMEDIABLE_RESOURCES = {"reporting-assets", "sensitive-documents", "customer-records", "document-service"}

RESOURCE_META: dict[str, dict[str, Any]] = {
    "reporting-assets": {
        "name": "reporting_assets",
        "type": "FIRESTORE_COLLECTION",
        "collection_name": "reporting_assets",
        "critical": False,
        "criticality": 2,
        "protected": False,
        "monitoring": True,
    },
    "sensitive-documents": {
        "name": "sensitive_documents",
        "type": "FIRESTORE_COLLECTION",
        "collection_name": "sensitive_documents",
        "critical": True,
        "criticality": 9,
        "protected": False,
        "monitoring": True,
    },
    "customer-records": {
        "name": "customer_records",
        "type": "FIRESTORE_COLLECTION",
        "collection_name": "customer_records",
        "critical": True,
        "criticality": 8,
        "protected": False,
        "monitoring": True,
    },
    "document-service": {
        "name": "Local Document Service",
        "type": "LOCAL_DOCUMENT_SERVICE",
        "collection_name": "",
        "critical": False,
        "criticality": 8,
        "protected": False,
        "monitoring": True,
    },
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def load_json(name: str) -> Any:
    return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))


def knowledge(name: str) -> Any:
    return load_json(name)


def principal_email(principal: str | None) -> str | None:
    if not principal:
        return None
    if principal.startswith("firebaseUser:"):
        return principal.split("firebaseUser:", 1)[1]
    if principal.startswith("user:"):
        return principal.split("user:", 1)[1]
    return principal


def _fixture_uid(logical_id: str) -> str:
    return f"fixture-uid-{logical_id}"


@dataclass
class LabMap:
    mode: str
    environment_id: str
    project_id: str
    project_number: str
    region: str
    firestore_database: str
    local_document_service_url: str
    identities: dict[str, dict[str, Any]]
    resources: dict[str, dict[str, Any]]
    email_to_id: dict[str, str] = field(init=False)
    uid_to_id: dict[str, str] = field(init=False)
    name_to_id: dict[str, str] = field(init=False)

    def __post_init__(self) -> None:
        self.email_to_id = {}
        self.uid_to_id = {}
        for logical, info in self.identities.items():
            email = str(info.get("email") or "").strip().lower()
            if email:
                self.email_to_id[email] = logical
            uid = str(info.get("uid") or "").strip()
            if uid:
                self.uid_to_id[uid] = logical

        self.name_to_id = {}
        for logical, info in self.resources.items():
            for candidate in (
                logical,
                info.get("resource_name"),
                info.get("collection_name"),
                info.get("name"),
                info.get("service_url"),
            ):
                if candidate:
                    self.name_to_id[str(candidate)] = logical

    def register_uid(self, logical_id: str, uid: str) -> None:
        if logical_id in self.identities and uid:
            self.identities[logical_id]["uid"] = uid
            self.uid_to_id[uid] = logical_id

    def identity_email(self, logical_id: str) -> str:
        return str((self.identities.get(logical_id) or {}).get("email") or "")

    def identity_uid(self, logical_id: str) -> str:
        return str((self.identities.get(logical_id) or {}).get("uid") or "")

    def identity_id_for_email(self, email: str | None) -> str | None:
        clean = (principal_email(email) or "").strip().lower()
        return self.email_to_id.get(clean)

    def identity_id_for_uid(self, uid: str | None) -> str | None:
        return self.uid_to_id.get(str(uid or "").strip())

    def identity_id_for_principal(self, principal: str | None) -> str | None:
        if not principal:
            return None
        if principal in self.identities:
            return principal
        by_uid = self.identity_id_for_uid(principal)
        if by_uid:
            return by_uid
        return self.identity_id_for_email(principal)

    def resource_full_name(self, logical_id: str) -> str:
        return str((self.resources.get(logical_id) or {}).get("resource_name") or logical_id)

    def resource_id_for_name(self, name: str | None) -> str | None:
        if not name:
            return None
        if name in self.name_to_id:
            return self.name_to_id[name]
        # Handle collection/document paths like "sensitive_documents/customer001"
        head = str(name).strip("/").split("/", 1)[0]
        if head in self.name_to_id:
            return self.name_to_id[head]
        # Handle full Firestore REST paths containing ".../documents/{collection}/{doc}"
        if "/documents/" in str(name):
            after_docs = str(name).split("/documents/", 1)[1].strip("/")
            col = after_docs.split("/", 1)[0]
            if col in self.name_to_id:
                return self.name_to_id[col]
        return None

    def render(self, obj: Any) -> Any:
        """Substitute `${...}` lab placeholders recursively inside strings, dicts, and lists."""
        tokens = {
            "${project_id}": self.project_id,
            "${project_number}": self.project_number,
            "${region}": self.region,
            "${firestore_database}": self.firestore_database,
            "${document_service_url}": self.local_document_service_url,
            "${controller_email}": self.identity_email("controller"),
            "${reports_email}": self.identity_email("reports"),
            "${document_email}": self.identity_email("document"),
            "${analytics_email}": self.identity_email("analytics"),
            "${document_caller_email}": self.identity_email("document-caller"),
        }
        if isinstance(obj, str):
            out = obj
            for k, v in tokens.items():
                if k in out:
                    out = out.replace(k, v)
            return out
        if isinstance(obj, list):
            return [self.render(x) for x in obj]
        if isinstance(obj, dict):
            return {k: self.render(v) for k, v in obj.items()}
        return obj


def _identity_emails_from_settings(settings=None) -> dict[str, str]:
    if settings is not None:
        return {
            "controller": settings.controller_email,
            "reports": settings.reports_email,
            "document": settings.document_email,
            "analytics": settings.analytics_email,
            "document-caller": settings.document_caller_email,
        }
    return {
        "controller": "aegistwin-controller@aegistwin.local",
        "reports": "aegistwin-reports@aegistwin.local",
        "document": "aegistwin-document@aegistwin.local",
        "analytics": "aegistwin-analytics@aegistwin.local",
        "document-caller": "aegistwin-document-caller@aegistwin.local",
    }


def _build_identities_map(emails: dict[str, str], uids: dict[str, str] | None = None) -> dict[str, dict[str, Any]]:
    raw = json.loads((DATA_DIR / "baseline_permissions.json").read_text(encoding="utf-8"))
    ident_cfg = raw.get("identities", {})
    out: dict[str, dict[str, Any]] = {}
    for logical in IDENTITY_IDS:
        entry = ident_cfg.get(logical, {})
        uid = (uids or {}).get(logical) or _fixture_uid(logical)
        email = emails[logical]
        out[logical] = {
            "id": logical,
            "name": entry.get("name", f"aegistwin-{logical}"),
            "email": email,
            "uid": uid,
            "protected": bool(entry.get("protected", logical in PROTECTED_IDENTITIES)),
            "description": entry.get("description", ""),
            "approved_claims": dict(entry.get("approved_claims") or {}),
            "approved_entitlements": dict(entry.get("approved_entitlements") or {}),
        }
    return out


def _build_resources_map(project_id: str, database: str, region: str, service_url: str) -> dict[str, dict[str, Any]]:
    doc_root = f"projects/{project_id}/databases/{database}/documents"
    return {
        "reporting-assets": {
            **RESOURCE_META["reporting-assets"],
            "project_id": project_id,
            "location": region,
            "parent": doc_root,
            "resource_name": f"{doc_root}/reporting_assets",
        },
        "sensitive-documents": {
            **RESOURCE_META["sensitive-documents"],
            "project_id": project_id,
            "location": region,
            "parent": doc_root,
            "resource_name": f"{doc_root}/sensitive_documents",
        },
        "customer-records": {
            **RESOURCE_META["customer-records"],
            "project_id": project_id,
            "location": region,
            "parent": doc_root,
            "resource_name": f"{doc_root}/customer_records",
        },
        "document-service": {
            **RESOURCE_META["document-service"],
            "project_id": project_id,
            "location": "local",
            "parent": f"local://{project_id}",
            "resource_name": f"local/{project_id}/document-service",
            "service_url": service_url,
            "runtime_identity": "document",
        },
    }


def fixture_lab_map(fixture_dir: Path | None = None, settings=None) -> LabMap:
    project_id = "aegistwin-firebase-fixture"
    database = "(default)"
    region = "local-spark"
    service_url = settings.local_document_service_url if settings else "http://127.0.0.1:8010"
    if fixture_dir and (fixture_dir / "baseline.json").exists():
        try:
            base = json.loads((fixture_dir / "baseline.json").read_text(encoding="utf-8"))
            project_id = base.get("project_id") or project_id
            region = base.get("region") or region
        except Exception:
            pass
    emails = _identity_emails_from_settings(settings)
    identities = _build_identities_map(emails)
    resources = _build_resources_map(project_id, database, region, service_url)
    return LabMap(
        mode="fixture",
        environment_id="fixture:local",
        project_id=project_id,
        project_number="000000000000",
        region=region,
        firestore_database=database,
        local_document_service_url=service_url,
        identities=identities,
        resources=resources,
    )


def firebase_lab_map(settings) -> LabMap:
    project_id = settings.firebase_project_id or "aegistwin-firebase-lab"
    project_number = settings.firebase_project_number or "501620472082"
    database = settings.firestore_database or "(default)"
    region = settings.region
    service_url = settings.local_document_service_url
    emails = _identity_emails_from_settings(settings)
    uids = {logical: str((settings.firebase_names or {}).get(f"uid_{logical}") or "") for logical in IDENTITY_IDS}
    for logical in IDENTITY_IDS:
        if not uids[logical]:
            uids[logical] = _fixture_uid(logical)
    identities = _build_identities_map(emails, uids=uids)
    resources = _build_resources_map(project_id, database, region, service_url)
    return LabMap(
        mode="firebase",
        environment_id=f"firebase:{project_id}",
        project_id=project_id,
        project_number=project_number,
        region=region,
        firestore_database=database,
        local_document_service_url=service_url,
        identities=identities,
        resources=resources,
    )


def services() -> list[Service]:
    raw = load_json("dependencies.json")
    out: list[Service] = []
    for svc in raw.get("services", []):
        reqs = [ServiceRequirement(**r) for r in svc.get("requirements", [])]
        out.append(
            Service(
                id=svc["id"],
                name=svc["name"],
                criticality=svc["criticality"],
                identity=svc["identity"],
                description=svc.get("description", ""),
                requirements=reqs,
            )
        )
    return out


def baseline_spec() -> dict[str, Any]:
    return load_json("baseline_permissions.json")


def approved_identities_baseline(lab: LabMap) -> dict[str, dict[str, Any]]:
    spec = baseline_spec().get("identities", {})
    out: dict[str, dict[str, Any]] = {}
    for logical in IDENTITY_IDS:
        entry = spec.get(logical, {})
        ent = entry.get("approved_entitlements") or {}
        out[logical] = {
            "custom_claims": dict(entry.get("approved_claims") or {}),
            "allowed_collections": list(ent.get("allowed_collections") or []),
            "document_service_invoke": bool(ent.get("document_service_invoke", False)),
            "disabled": bool(ent.get("disabled", False)),
            "session_min_auth_time": 0,
            "block_elevated_claims": False,
        }
    return out


def approved_security_rules(lab: LabMap) -> SecurityRulesPolicy:
    sr = baseline_spec().get("security_rules", {})
    rules = [FirestoreRule(**r) for r in sr.get("rules", [])]
    return SecurityRulesPolicy(
        ruleset_name=f"projects/{lab.project_id}/rulesets/baseline-approved",
        etag=f"rules-baseline-{lab.project_id}",
        rules_version=str(sr.get("rules_version", "2")),
        default_deny=bool(sr.get("default_deny", True)),
        rules=rules,
        unparsed_statements=[],
    )


def approved_document_service_policy(lab: LabMap) -> DocumentServicePolicy:
    ds = baseline_spec().get("document_service_policy", {})
    return DocumentServicePolicy(
        etag=f"docsvc-baseline-{lab.project_id}",
        require_firebase_id_token=bool(ds.get("require_firebase_id_token", True)),
        expected_audience=lab.project_id,
        allowed_roles=list(ds.get("allowed_roles") or ["document_caller"]),
        required_scope=str(ds.get("required_scope") or "document_service:invoke"),
        revoked_before_by_uid={},
        runtime_identity=str(ds.get("runtime_identity") or "document"),
    )


def sample_data() -> dict[str, Any]:
    path = LAB_DIR / "sample_data.json"
    if not path.exists():
        return {"customers": [], "reporting_assets": [], "sensitive_documents": []}
    return json.loads(path.read_text(encoding="utf-8"))


def build_baseline_environment(lab: LabMap, mode: str | None = None) -> Environment:
    eff_mode = "firebase" if (mode or lab.mode) == "firebase" else "fixture"
    data = sample_data()
    approved = approved_identities_baseline(lab)

    identities: list[Identity] = []
    for logical in IDENTITY_IDS:
        info = lab.identities[logical]
        base = approved[logical]
        identities.append(
            Identity(
                id=logical,
                name=info["name"],
                email=info["email"],
                uid=info["uid"],
                resource_name=f"projects/{lab.project_id}/auth/users/{info['uid']}",
                disabled=base["disabled"],
                email_verified=True,
                custom_claims=dict(base["custom_claims"]),
                allowed_collections=list(base["allowed_collections"]),
                document_service_invoke=bool(base["document_service_invoke"]),
                session_min_auth_time=0,
                block_elevated_claims=False,
                protected=bool(info["protected"]),
                description=info.get("description", ""),
            )
        )

    cust_ids = [c["customer_id"] for c in data.get("customers", [])] or [f"CUST{i:03d}" for i in range(1, 13)]
    sens_docs = [c["document"] for c in data.get("customers", []) if c.get("document")]
    raw_sens = data.get("sensitive_documents") or {}
    if isinstance(raw_sens, dict):
        for doc_id in raw_sens:
            if doc_id not in sens_docs:
                sens_docs.append(doc_id)
    elif isinstance(raw_sens, list):
        for d in raw_sens:
            doc_id = d.get("id") or d.get("doc_id")
            if doc_id and doc_id not in sens_docs:
                sens_docs.append(doc_id)
    if not sens_docs:
        sens_docs = ["customer001.json", "customer002.json", "customer003.json", "customer004.json", "customer005.json"]

    raw_rep = data.get("reporting_assets") or data.get("report_files") or {}
    if isinstance(raw_rep, dict):
        rep_docs = list(raw_rep.keys())
    else:
        rep_docs = [r.get("id") or r.get("doc_id") for r in raw_rep if (r.get("id") or r.get("doc_id"))]
    if not rep_docs:
        rep_docs = ["report-2026-01.csv", "report-2026-02.csv"]

    doc_ids_by_res = {
        "reporting-assets": rep_docs,
        "sensitive-documents": sens_docs,
        "customer-records": cust_ids,
        "document-service": [],
    }

    resources: list[Resource] = []
    for rid in RESOURCE_IDS:
        rm = lab.resources[rid]
        kwargs: dict[str, Any] = {
            "id": rid,
            "name": rm["name"],
            "type": rm["type"],
            "resource_name": rm["resource_name"],
            "project_id": rm["project_id"],
            "location": rm["location"],
            "parent": rm["parent"],
            "criticality": rm["criticality"],
            "critical": rm["critical"],
            "protected": rm["protected"],
            "monitoring": rm["monitoring"],
            "collection_name": rm.get("collection_name", ""),
            "document_ids": list(doc_ids_by_res[rid]),
        }
        if rid == "document-service":
            kwargs["runtime_identity"] = "document"
            kwargs["service_url"] = rm.get("service_url") or lab.local_document_service_url
            kwargs["verify_firebase_token"] = True
            kwargs["returns_data_from"] = [
                {
                    "resource": "customer-records",
                    "collection": "customer_records",
                    "permission": "firestore.documents.get",
                    "documents": cust_ids[:5],
                },
                {
                    "resource": "sensitive-documents",
                    "collection": "sensitive_documents",
                    "permission": "firestore.documents.get",
                    "documents": sens_docs,
                },
            ]
        resources.append(Resource(**kwargs))

    return Environment(
        provider="firebase",
        mode=eff_mode,
        environment_id=lab.environment_id,
        project_id=lab.project_id,
        project_number=lab.project_number,
        region=lab.region,
        plan="spark",
        billing_required=False,
        discovered_at=utcnow(),
        discovery_status="complete",
        discovery_complete=True,
        identities=identities,
        resources=resources,
        services=services(),
        services_running=True,
        security_rules=approved_security_rules(lab),
        document_service_policy=approved_document_service_policy(lab),
        firestore_database_edition="STANDARD",
        firestore_free_tier=True,
        guardrail_visibility="complete",
    )
