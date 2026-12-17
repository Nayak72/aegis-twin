"""GCP laboratory resource map, knowledge-base loader, and approved baseline builder."""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..config import DATA_DIR, REPO_ROOT
from ..schemas import (
    Environment,
    IamBinding,
    IamCondition,
    IamPolicy,
    Identity,
    Resource,
    ResourceHierarchyNode,
    RoleDefinition,
    Service,
)

LAB_DIR = REPO_ROOT / "lab"

IDENTITY_IDS = ["controller", "reports", "document", "analytics", "document-caller"]
RESOURCE_IDS = ["sensitive-bucket", "report-bucket", "firestore-db", "document-service"]
PROTECTED_IDENTITIES = {"controller", "document"}
REMEDIABLE_IDENTITIES = {"reports", "analytics", "document-caller"}
REMEDIABLE_RESOURCES = {"sensitive-bucket", "report-bucket", "document-service"}

RESOURCE_META = {
    "sensitive-bucket": {"type": "GCS_BUCKET", "criticality": 10, "critical": True},
    "report-bucket": {"type": "GCS_BUCKET", "criticality": 3, "critical": False},
    "firestore-db": {"type": "FIRESTORE_DATABASE", "criticality": 10, "critical": True},
    "document-service": {"type": "CLOUD_RUN_SERVICE", "criticality": 6, "critical": False},
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


@lru_cache
def load_json(name: str) -> Any:
    return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))


def knowledge(name: str) -> Any:
    """Return a deep copy so callers never mutate cached knowledge files."""
    return copy.deepcopy(load_json(name))


def principal_email(principal: str | None) -> str | None:
    """Normalize serviceAccount:/user:/principal:// strings into an email identifier when present."""
    if not principal:
        return principal
    p = str(principal).strip()
    if p.startswith("serviceAccount:"):
        return p[len("serviceAccount:"):]
    if p.startswith("user:"):
        return p[len("user:"):]
    if p.startswith("principal://iam.googleapis.com/") and "/serviceAccounts/" in p:
        return p.split("/serviceAccounts/", 1)[1]
    return p


@dataclass
class LabMap:
    """Maps logical lab IDs to concrete GCP project IDs, SA emails, and resource names."""

    project_id: str
    project_number: str
    region: str
    names: dict[str, str]
    operator_names: list[str] = field(default_factory=list)
    operator_principals: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.operator_principals = {principal_email(p) for p in self.operator_principals if p}

    def is_operator(
        self,
        actor_principal: str | None,
        actor_name: str | None = None,
        project_id: str | None = None,
    ) -> bool:
        if project_id and project_id != self.project_id:
            return False
        email = principal_email(actor_principal)
        controller = principal_email(self.names.get("controller"))
        if email and (email in self.operator_principals or (controller and email == controller)):
            return True
        return bool(actor_name and actor_name in self.operator_names)

    def sa_email(self, logical: str) -> str:
        val = self.names[logical]
        if "@" in val:
            return val
        return f"{val}@{self.project_id}.iam.gserviceaccount.com"

    def sa_short_name(self, logical: str) -> str:
        return self.sa_email(logical).split("@", 1)[0]

    def member(self, logical: str) -> str:
        return f"serviceAccount:{self.sa_email(logical)}"

    def full_resource_name(self, logical: str) -> str:
        if logical in IDENTITY_IDS:
            return f"projects/{self.project_id}/serviceAccounts/{self.sa_email(logical)}"
        name = self.names[logical]
        meta = RESOURCE_META.get(logical)
        if not meta:
            raise KeyError(logical)
        if meta["type"] == "GCS_BUCKET":
            return f"//storage.googleapis.com/projects/_/buckets/{name}"
        if meta["type"] == "FIRESTORE_DATABASE":
            return f"//firestore.googleapis.com/projects/{self.project_id}/databases/{name}"
        if meta["type"] == "CLOUD_RUN_SERVICE":
            return f"//run.googleapis.com/projects/{self.project_id}/locations/{self.region}/services/{name}"
        raise KeyError(logical)

    def placeholders(self) -> dict[str, str]:
        return {
            "project_id": self.project_id,
            "project_number": self.project_number,
            "region": self.region,
            "controller_sa_name": self.sa_short_name("controller"),
            "controller_sa_email": self.sa_email("controller"),
            "reports_sa_name": self.sa_short_name("reports"),
            "reports_sa_email": self.sa_email("reports"),
            "document_sa_name": self.sa_short_name("document"),
            "document_sa_email": self.sa_email("document"),
            "analytics_sa_name": self.sa_short_name("analytics"),
            "analytics_sa_email": self.sa_email("analytics"),
            "document_caller_sa_name": self.sa_short_name("document-caller"),
            "document_caller_sa_email": self.sa_email("document-caller"),
            "sensitive_bucket": self.names["sensitive-bucket"],
            "report_bucket": self.names["report-bucket"],
            "firestore_db": self.names.get("firestore-db", "(default)"),
            "document_service": self.names["document-service"],
            "document_service_url": self.names.get("document-service-url", f"https://{self.names['document-service']}-{self.region}.run.app"),
        }

    def render(self, template: Any) -> Any:
        text = json.dumps(template)
        for key, value in self.placeholders().items():
            text = text.replace("${" + key + "}", value)
        if "${" in text:
            raise ValueError("unrendered placeholder in GCP policy template")
        return json.loads(text)

    def logical_for_name(self, name: str) -> str | None:
        clean = principal_email(name)
        for logical, real in self.names.items():
            if real == name or real == clean:
                return logical
            if logical in IDENTITY_IDS and (self.sa_email(logical) == clean or self.sa_short_name(logical) == clean):
                return logical
        return None

    def logical_for_resource_name(self, res_name: str) -> str | None:
        if not res_name:
            return None
        s = res_name.strip()
        for logical in IDENTITY_IDS + RESOURCE_IDS:
            if logical not in self.names and logical != "firestore-db":
                continue
            try:
                full = self.full_resource_name(logical)
            except KeyError:
                continue
            real = self.names.get(logical, "")
            if (
                s == full
                or s.startswith(full + "/")
                or s == f"projects/_/buckets/{real}"
                or s.startswith(f"projects/_/buckets/{real}/objects/")
                or s == f"gs://{real}"
                or s.startswith(f"gs://{real}/")
                or (logical == "firestore-db" and f"/databases/{real}" in s)
                or (logical == "document-service" and f"/services/{real}" in s)
            ):
                return logical
            if logical in IDENTITY_IDS and self.sa_email(logical) in s:
                return logical
        return None


def fixture_lab_map(fixture_dir: Path) -> LabMap:
    data = json.loads((fixture_dir / "baseline.json").read_text(encoding="utf-8"))
    lab = data["lab"]
    return LabMap(
        project_id=lab["project_id"],
        project_number=str(lab.get("project_number", "100000000001")),
        region=lab.get("region", "us-central1"),
        names=lab["names"],
        operator_names=lab.get("operator_names", ["aegistwin-lab-operator", "aegistwin-provisioner"]),
        operator_principals=set(lab.get("operator_principals", [])),
    )


def gcp_lab_map(settings) -> LabMap:
    names = {
        "controller": settings.controller_service_account,
        "reports": settings.reports_service_account,
        "document": settings.document_service_account,
        "analytics": settings.analytics_service_account,
        "document-caller": settings.document_caller_service_account,
        "sensitive-bucket": settings.sensitive_bucket,
        "report-bucket": settings.report_bucket,
        "firestore-db": settings.firestore_database or "(default)",
        "document-service": settings.document_service,
        "document-service-url": settings.document_service_url,
        "logging-sink": settings.logging_sink,
        "pubsub-topic": settings.pubsub_topic,
        "pubsub-subscription": settings.pubsub_subscription,
    }
    names = {k: v for k, v in names.items() if v}
    names.update({k: v for k, v in (settings.gcp_names or {}).items() if v})
    names.setdefault("firestore-db", settings.firestore_database or "(default)")
    ops = [n for n in ("aegistwin-lab-operator", "aegistwin-provisioner") if n]
    principals = {p for p in (settings.authorized_operator_principals or []) if p}
    if settings.controller_service_account:
        principals.add(settings.controller_service_account)
    return LabMap(
        project_id=settings.gcp_project_id,
        project_number=str(settings.gcp_project_number),
        region=settings.gcp_region,
        names=names,
        operator_names=ops,
        operator_principals=principals,
    )


def services() -> list[Service]:
    return [Service(**s) for s in knowledge("dependencies.json")["services"]]


def builtin_role_definitions() -> dict[str, RoleDefinition]:
    raw = knowledge("baseline_permissions.json").get("roles", {})
    return {
        role_name: RoleDefinition(
            name=role_name,
            title=spec.get("title", role_name),
            included_permissions=list(spec.get("included_permissions", [])),
            custom=bool(spec.get("custom", False)),
        )
        for role_name, spec in raw.items()
    }


def _to_bindings(raw_list: list[dict]) -> list[IamBinding]:
    out = []
    for item in raw_list:
        cond = IamCondition(**item["condition"]) if item.get("condition") else None
        out.append(IamBinding(role=item["role"], members=sorted(set(item.get("members", []))), condition=cond))
    return out


def approved_project_bindings(lab: LabMap) -> list[IamBinding]:
    raw = knowledge("baseline_permissions.json").get("project_iam_bindings", [])
    return _to_bindings(lab.render(raw))


def approved_resource_bindings(lab: LabMap, logical: str) -> list[IamBinding]:
    raw = knowledge("baseline_permissions.json").get("resource_iam_bindings", {}).get(logical, [])
    return _to_bindings(lab.render(raw))


def approved_sa_bindings(lab: LabMap, logical: str) -> list[IamBinding]:
    raw = knowledge("baseline_permissions.json").get("service_account_iam_bindings", {}).get(logical, [])
    return _to_bindings(lab.render(raw))


def containment_prefix() -> str:
    return knowledge("baseline_permissions.json")["approved_containment_roles"]["deny_prefix"]


def sample_data() -> dict:
    return json.loads((LAB_DIR / "sample_data.json").read_text(encoding="utf-8"))


def build_baseline_environment(lab: LabMap, mode: str = "fixture") -> Environment:
    """Render the approved GCP least-privilege baseline as an Environment model."""
    labels = {"aegistwin": "lab", "managed-by": "aegistwin"}
    data = sample_data()
    base_spec = knowledge("baseline_permissions.json")
    ident_meta = base_spec.get("identities", {})

    identities: list[Identity] = []
    for logical in IDENTITY_IDS:
        spec = lab.render(ident_meta.get(logical, {}))
        sa_bindings = approved_sa_bindings(lab, logical)
        identities.append(
            Identity(
                id=logical,
                name=lab.sa_short_name(logical),
                email=lab.sa_email(logical),
                unique_id=f"10{abs(hash(logical)) % 10**17:017d}",
                type="SERVICE_ACCOUNT",
                resource_name=lab.full_resource_name(logical),
                disabled=False,
                iam_policy=IamPolicy(version=3, etag=f"baseline-sa-{logical}", bindings=sa_bindings),
                protected=logical in PROTECTED_IDENTITIES,
                labels=dict(labels),
                description=spec.get("description", ""),
            )
        )

    resources: list[Resource] = []
    for logical in RESOURCE_IDS:
        meta = RESOURCE_META[logical]
        res_bindings = approved_resource_bindings(lab, logical)
        r = Resource(
            id=logical,
            name=lab.names.get(logical, "(default)"),
            type=meta["type"],
            resource_name=lab.full_resource_name(logical),
            project_id=lab.project_id,
            location=lab.region,
            parent=f"projects/{lab.project_id}",
            criticality=meta["criticality"],
            critical=meta["critical"],
            protected=meta.get("protected", False),
            monitoring=False,
            iam_policy=IamPolicy(version=3, etag=f"baseline-res-{logical}", bindings=res_bindings)
            if logical != "firestore-db"
            else None,
            labels=dict(labels),
            tags={"aegistwin_lab": "true", "resource_role": logical},
        )
        if logical == "sensitive-bucket":
            r.objects = sorted(data.get("sensitive_documents", {}).keys())
            r.uniform_bucket_level_access = True
            r.public_access_prevention = "enforced"
        elif logical == "report-bucket":
            r.objects = sorted(data.get("report_files", {}).keys())
            r.uniform_bucket_level_access = True
            r.public_access_prevention = "enforced"
        elif logical == "firestore-db":
            r.collections = ["customers"]
        elif logical == "document-service":
            r.runtime_service_account = "document"
            r.service_url = lab.placeholders()["document_service_url"]
            r.ingress = "INGRESS_TRAFFIC_ALL"
            r.invoker_iam_checked = True
            r.returns_data_from = [
                {"resource": "sensitive-bucket", "permission": "storage.objects.get", "object_prefix": "documents/"},
                {"resource": "firestore-db", "permission": "datastore.entities.get", "collection": "customers"},
            ]
        resources.append(r)

    project_policy = IamPolicy(
        version=3,
        etag="baseline-project",
        bindings=approved_project_bindings(lab),
    )
    hierarchy = [
        ResourceHierarchyNode(
            level_type="project",
            resource_name=f"projects/{lab.project_id}",
            display_name=lab.project_id,
            iam_policy=project_policy,
            deny_policies=[],
            iam_readable=True,
            deny_readable=True,
            ancestry_complete=True,
        )
    ]
    env_id = "fixture:local" if mode == "fixture" else f"gcp:{lab.project_id}:{lab.project_number}:{lab.region}"
    return Environment(
        provider="gcp",
        mode="fixture" if mode == "fixture" else "gcp",
        environment_id=env_id,
        project_id=lab.project_id,
        project_number=lab.project_number,
        region=lab.region,
        organization_id=None,
        ancestry_status="standalone_no_org",
        discovery_status="complete",
        discovery_complete=True,
        identities=identities,
        resources=resources,
        services=services(),
        services_running=True,
        project_iam_policy=project_policy,
        role_definitions=builtin_role_definitions(),
        hierarchy=hierarchy,
        deny_policies=[],
        pab_policies=[],
        org_policies=[],
        audit_config={"data_access_enabled": True, "services": ["storage.googleapis.com", "iamcredentials.googleapis.com", "run.googleapis.com", "firestore.googleapis.com"]},
        monitoring_health={"status": "healthy" if mode == "fixture" else "unverified"},
        guardrail_visibility="standalone_no_org",
    )
