"""Lab resource map, knowledge-base loading and policy template rendering."""
from __future__ import annotations

import copy
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from ..config import DATA_DIR, REPO_ROOT
from ..schemas import AccessKey, Environment, Identity, Policy, Resource, Service

LAB_DIR = REPO_ROOT / "lab"

IDENTITY_IDS = ["lab-reports-user", "lab-document-user", "lab-analytics-role", "lab-lambda-role"]
RESOURCE_IDS = ["aegis-sensitive-data", "aegis-report-assets", "aegis-cloudtrail-logs", "aegis-customers", "aegis-document-service"]
# Identities whose configuration remediation may change. The Lambda execution role is protected.
REMEDIABLE_IDENTITIES = {"lab-reports-user", "lab-document-user", "lab-analytics-role"}
# Application buckets whose bucket policy may be restored to the approved template (never the CloudTrail bucket).
REMEDIABLE_RESOURCES = {"aegis-sensitive-data", "aegis-report-assets"}

RESOURCE_META = {
    "aegis-sensitive-data": {"type": "S3_BUCKET", "criticality": 10, "critical": True},
    "aegis-report-assets": {"type": "S3_BUCKET", "criticality": 3, "critical": False},
    "aegis-cloudtrail-logs": {"type": "S3_BUCKET", "criticality": 9, "critical": False, "protected": True, "monitoring": True},
    "aegis-customers": {"type": "DYNAMODB_TABLE", "criticality": 10, "critical": True},
    "aegis-document-service": {"type": "LAMBDA_FUNCTION", "criticality": 6, "critical": False},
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
    """Return a deep copy so callers never mutate the cached knowledge base."""
    return copy.deepcopy(load_json(name))


@dataclass
class LabMap:
    """Maps logical lab ids to real names/ARNs (from fixture baseline or Terraform outputs)."""
    account_id: str
    region: str
    names: dict[str, str]
    operator_names: list[str] = field(default_factory=list)

    def arn(self, logical: str) -> str:
        n = self.names[logical]
        meta = RESOURCE_META.get(logical)
        if logical.endswith("-user"):
            return f"arn:aws:iam::{self.account_id}:user/{n}"
        if logical.endswith("-role"):
            return f"arn:aws:iam::{self.account_id}:role/{n}"
        if meta and meta["type"] == "S3_BUCKET":
            return f"arn:aws:s3:::{n}"
        if meta and meta["type"] == "DYNAMODB_TABLE":
            return f"arn:aws:dynamodb:{self.region}:{self.account_id}:table/{n}"
        if meta and meta["type"] == "LAMBDA_FUNCTION":
            return f"arn:aws:lambda:{self.region}:{self.account_id}:function:{n}"
        raise KeyError(logical)

    def placeholders(self) -> dict[str, str]:
        return {
            "account": self.account_id,
            "region": self.region,
            "reports_user": self.names["lab-reports-user"],
            "document_user": self.names["lab-document-user"],
            "analytics_role": self.names["lab-analytics-role"],
            "lambda_role": self.names["lab-lambda-role"],
            "sensitive_bucket": self.names["aegis-sensitive-data"],
            "report_bucket": self.names["aegis-report-assets"],
            "table": self.names["aegis-customers"],
            "function": self.names["aegis-document-service"],
        }

    def render(self, template: Any) -> Any:
        text = json.dumps(template)
        for key, value in self.placeholders().items():
            text = text.replace("${" + key + "}", value)
        if "${" in text:
            raise ValueError("unrendered placeholder in policy template")
        return json.loads(text)

    def logical_for_name(self, name: str) -> str | None:
        for logical, real in self.names.items():
            if real == name:
                return logical
        return None

    def logical_for_arn(self, arn: str) -> str | None:
        """Resolve a resource/identity ARN (or object ARN) to a logical lab id."""
        if not arn:
            return None
        for logical in self.names:
            try:
                base = self.arn(logical)
            except KeyError:
                continue
            if arn == base or arn.startswith(base + "/") or arn.startswith(base + ":"):
                return logical
        return None


def fixture_lab_map(fixture_dir: Path) -> LabMap:
    data = json.loads((fixture_dir / "baseline.json").read_text(encoding="utf-8"))
    lab = data["lab"]
    return LabMap(lab["account_id"], lab["region"], lab["names"], lab.get("operator_names", []))


def aws_lab_map(settings) -> LabMap:
    ops = [n for n in [settings.operator_user_name, "aegistwin-provisioner"] if n]
    return LabMap(settings.allowed_account_id, settings.aws_region, dict(settings.aws_names), ops)


def services() -> list[Service]:
    return [Service(**s) for s in knowledge("dependencies.json")["services"]]


def approved_policies(lab: LabMap, logical: str) -> dict[str, dict]:
    ident = knowledge("baseline_permissions.json")["identities"].get(logical, {})
    return {name: lab.render(doc) for name, doc in ident.get("inline_policies", {}).items()}


def approved_trust(lab: LabMap, logical: str) -> dict | None:
    ident = knowledge("baseline_permissions.json")["identities"].get(logical, {})
    return lab.render(ident["trust_policy"]) if "trust_policy" in ident else None


def approved_resource_policy(lab: LabMap, logical: str) -> dict | None:
    doc = knowledge("baseline_permissions.json").get("resource_policies", {}).get(logical)
    return lab.render(doc) if doc else None


def containment_prefix() -> str:
    return knowledge("baseline_permissions.json")["containment_policy_prefix"]


def sample_data() -> dict:
    return json.loads((LAB_DIR / "sample_data.json").read_text(encoding="utf-8"))


def build_baseline_environment(lab: LabMap, designated_keys: dict[str, str], mode: str = "fixture") -> Environment:
    """Render the approved baseline as a normalized environment (used for fixtures and reset targets)."""
    tags = {"aegistwin": "lab"}
    data = sample_data()
    identities = []
    for logical in IDENTITY_IDS:
        kind = "IAM_USER" if logical.endswith("-user") else "IAM_ROLE"
        keys = []
        if kind == "IAM_USER" and designated_keys.get(logical):
            keys = [AccessKey(access_key_id=designated_keys[logical], status="Active", designated=True)]
        identities.append(Identity(
            id=logical, name=lab.names[logical], type=kind, arn=lab.arn(logical),
            policies=[Policy(name=n, document=d) for n, d in approved_policies(lab, logical).items()],
            trust_policy=approved_trust(lab, logical), access_keys=keys,
            protected=logical == "lab-lambda-role", tags=tags,
        ))
    resources = []
    for logical in RESOURCE_IDS:
        meta = RESOURCE_META[logical]
        r = Resource(id=logical, name=lab.names[logical], type=meta["type"], arn=lab.arn(logical),
                     criticality=meta["criticality"], critical=meta["critical"],
                     protected=meta.get("protected", False), monitoring=meta.get("monitoring", False), tags=tags)
        if logical == "aegis-sensitive-data":
            r.objects = sorted(data["sensitive_documents"].keys())
        elif logical == "aegis-report-assets":
            r.objects = sorted(data["report_files"].keys())
        elif logical == "aegis-document-service":
            r.execution_role = "lab-lambda-role"
            r.returns_data_from = [
                {"resource": "aegis-sensitive-data", "action": "s3:GetObject", "object_prefix": "documents/"},
                {"resource": "aegis-customers", "action": "dynamodb:GetItem"},
            ]
        r.resource_policy = approved_resource_policy(lab, logical)
        resources.append(r)
    return Environment(mode=mode, account_id=lab.account_id, region=lab.region, identities=identities,
                       resources=resources, services=services())
