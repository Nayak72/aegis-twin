"""Authoritative GCP resource, IAM, deny-policy, and hierarchy discovery."""
from __future__ import annotations

import logging
from typing import Any

from ..config import Settings
from ..core.lab_model import IDENTITY_IDS, LabMap, builtin_role_definitions, utcnow
from ..schemas import (
    DenyPolicy,
    DenyRule,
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
from .gcp_auth import controller_credentials

log = logging.getLogger("aegistwin.gcp.discovery")


def _to_binding(proto_binding) -> IamBinding:
    cond = None
    c = getattr(proto_binding, "condition", None)
    if c and getattr(c, "expression", ""):
        cond = IamCondition(
            expression=str(c.expression),
            title=str(getattr(c, "title", "") or ""),
            description=str(getattr(c, "description", "") or ""),
        )
    return IamBinding(role=str(proto_binding.role), members=sorted(str(m) for m in (proto_binding.members or ())), condition=cond)


def _policy_from_proto(proto_policy, *, resource_name: str, target_type: str, target_id: str) -> IamPolicy:
    etag_raw = getattr(proto_policy, "etag", b"")
    if isinstance(etag_raw, bytes):
        import base64
        etag = base64.b64encode(etag_raw).decode("ascii") if etag_raw else ""
    else:
        etag = str(etag_raw or "")
    bindings = [_to_binding(b) for b in (getattr(proto_policy, "bindings", None) or [])]
    return IamPolicy(
        resource_name=resource_name,
        target_type=target_type,
        target_id=target_id,
        bindings=bindings,
        etag=etag,
        version=int(getattr(proto_policy, "version", 3) or 3),
    )


def _role_definition_from_iam(iam_client, role_name: str, known_roles: dict[str, RoleDefinition], warnings: list[str]) -> None:
    if role_name in known_roles:
        return
    try:
        role_obj = iam_client.get_role(name=role_name)
        known_roles[role_name] = RoleDefinition(
            name=role_name,
            title=str(getattr(role_obj, "title", "") or role_name),
            included_permissions=sorted(str(p) for p in (getattr(role_obj, "included_permissions", None) or ())),
            custom=role_name.startswith("projects/"),
        )
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"Could not read IAM role definition '{role_name}': {type(exc).__name__}; permissions may be partial.")


def _discover_cloud_asset_ancestry(creds, project_id: str, warnings: list[str]) -> tuple[list[ResourceHierarchyNode], str]:
    """Determine project parent & hierarchy (standalone_no_org vs folder/org parent) reliably."""
    from google.cloud import resourcemanager_v3

    rm = resourcemanager_v3.ProjectsClient(credentials=creds)
    proj = rm.get_project(name=f"projects/{project_id}")
    num = str(proj.name).split("/")[-1]
    parent = str(getattr(proj, "parent", "") or "")
    hierarchy: list[ResourceHierarchyNode] = [
        ResourceHierarchyNode(resource_name=f"projects/{num}", level_type="project"),
    ]
    if not parent:
        return hierarchy, "standalone_no_org"
    if parent.startswith("organizations/"):
        hierarchy.insert(0, ResourceHierarchyNode(resource_name=parent, level_type="organization", iam_readable=False, deny_readable=False, ancestry_complete=False))
        return hierarchy, "unknown"
    if parent.startswith("folders/"):
        hierarchy.insert(0, ResourceHierarchyNode(resource_name=parent, level_type="folder", iam_readable=False, deny_readable=False, ancestry_complete=False))
        return hierarchy, "unknown"
    return hierarchy, "complete"


def _discover_deny_policies(creds, project_number: str, warnings: list[str]) -> tuple[list[DenyPolicy], bool]:
    """Read GCP IAM v2 deny policies attached to this project if readable; preserve uncertainty on 403/errors."""
    from google.auth.transport.requests import AuthorizedSession

    session = AuthorizedSession(creds)
    parent = f"cloudresourcemanager.googleapis.com%2Fprojects%2F{project_number}"
    url = f"https://iam.googleapis.com/v2/policies/{parent}/denypolicies"
    records: list[dict] = []
    token = None
    seen_tokens: set[str] = set()
    for _ in range(50):
        try:
            resp = session.get(url, params={"pageToken": token}, timeout=10) if token else session.get(url, timeout=10)
            if resp.status_code != 200:
                warnings.append(f"IAM Deny Policy list returned HTTP {resp.status_code}; policy visibility is UNKNOWN.")
                return [], False
            data = resp.json() or {}
            if not isinstance(data, dict) or not isinstance(data.get("policies", []), list):
                raise ValueError("invalid deny policy list response")
            records.extend(data.get("policies", []))
            token = data.get("nextPageToken")
            if not token:
                break
            if not isinstance(token, str) or token in seen_tokens:
                raise ValueError("invalid or repeated deny policy page token")
            seen_tokens.add(token)
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"IAM Deny Policy lookup failed ({type(exc).__name__}); deny-policy state is UNKNOWN.")
            return [], False
    else:
        warnings.append("IAM Deny Policy list exceeded the bounded page limit; policy visibility is UNKNOWN.")
        return [], False
    policies: list[DenyPolicy] = []
    for p in records:
        rules = []
        for r in p.get("rules", []) or []:
            dr = r.get("denyRule") or {}
            cond = None
            if dr.get("denialCondition") and dr["denialCondition"].get("expression"):
                cond = IamCondition(
                    expression=dr["denialCondition"]["expression"],
                    title=dr["denialCondition"].get("title", ""),
                    description=dr["denialCondition"].get("description", ""),
                )
            rules.append(
                DenyRule(
                    id=r.get("description") or "rule",
                    denied_principals=list(dr.get("deniedPrincipals", [])),
                    exception_principals=list(dr.get("exceptionPrincipals", [])),
                    denied_permissions=list(dr.get("deniedPermissions", [])),
                    exception_permissions=list(dr.get("exceptionPermissions", [])),
                    denial_condition=cond,
                )
            )
        policies.append(
            DenyPolicy(
                name=p.get("name", ""),
                display_name=p.get("displayName", ""),
                attachment_point=f"cloudresourcemanager.googleapis.com/projects/{project_number}",
                rules=rules,
                etag=p.get("etag", ""),
            )
        )
    return policies, True


def discover_environment(settings: Settings, lab: LabMap, *, verify_cloud_asset: bool = True) -> Environment:
    """Discover the full dedicated GCP laboratory using Cloud Asset Inventory & authoritative service APIs."""
    from google.cloud import asset_v1, firestore_admin_v1, iam_admin_v1, resourcemanager_v3, run_v2, storage
    from google.iam.v1 import iam_policy_pb2, options_pb2

    pid = settings.gcp_project_id
    if not pid:
        raise RuntimeError("GCP_PROJECT_ID must be set in Live GCP mode.")

    creds, _, _, _, _ = controller_credentials(settings)
    rm = resourcemanager_v3.ProjectsClient(credentials=creds)
    iam_admin = iam_admin_v1.IAMClient(credentials=creds)
    gcs = storage.Client(project=pid, credentials=creds)
    run_client = run_v2.ServicesClient(credentials=creds)

    warnings: list[str] = []
    advisories: list[str] = []
    discovery_complete = True

    proj = rm.get_project(name=f"projects/{pid}")
    project_number = str(proj.name).split("/")[-1]
    if settings.gcp_project_number and project_number != settings.gcp_project_number:
        raise RuntimeError(f"Discovered project number {project_number} differs from configured {settings.gcp_project_number}")

    hierarchy, org_vis = _discover_cloud_asset_ancestry(creds, pid, warnings)
    ancestry_status = "standalone_no_org" if org_vis == "standalone_no_org" else "unknown"

    if verify_cloud_asset:
        try:
            asset_client = asset_v1.AssetServiceClient(credentials=creds)
            # Lightweight bounded asset sample check (fresh reads below are authoritative for IAM/mutation)
            _ = list(
                asset_client.list_assets(
                    request={
                        "parent": f"projects/{project_number}",
                        "page_size": 10,
                    },
                    timeout=10,
                )
            )
        except Exception as exc:  # noqa: BLE001
            advisories.append(f"Cloud Asset Inventory listing unavailable ({type(exc).__name__}); using authoritative service APIs.")

    known_roles = builtin_role_definitions()

    # 1. Project IAM policy (authoritative v3 for conditions)
    project_policy: IamPolicy | None = None
    try:
        req = iam_policy_pb2.GetIamPolicyRequest(
            resource=f"projects/{pid}",
            options=options_pb2.GetPolicyOptions(requested_policy_version=3),
        )
        p_iam = rm.get_iam_policy(request=req)
        project_policy = _policy_from_proto(p_iam, resource_name=f"//cloudresourcemanager.googleapis.com/projects/{project_number}", target_type="project", target_id=pid)
        for b in project_policy.bindings:
            _role_definition_from_iam(iam_admin, b.role, known_roles, warnings)
    except Exception as exc:  # noqa: BLE001
        discovery_complete = False
        warnings.append(f"Failed reading project IAM policy: {type(exc).__name__}")

    # 2. Controlled service accounts + their resource IAM policies
    identities: list[Identity] = []
    for lid in IDENTITY_IDS:
        sa_email = lab.sa_email(lid)
        sa_res_name = f"projects/{pid}/serviceAccounts/{sa_email}"
        try:
            sa = iam_admin.get_service_account(name=sa_res_name)
            sa_pol_raw = iam_admin.get_iam_policy(
                request=iam_policy_pb2.GetIamPolicyRequest(
                    resource=sa_res_name,
                    options=options_pb2.GetPolicyOptions(requested_policy_version=3),
                )
            )
            sa_pol = _policy_from_proto(
                sa_pol_raw,
                resource_name=f"//iam.googleapis.com/{sa_res_name}",
                target_type="service_account",
                target_id=lid,
            )
            for b in sa_pol.bindings:
                _role_definition_from_iam(iam_admin, b.role, known_roles, warnings)
            identities.append(
                Identity(
                    id=lid,
                    name=str(getattr(sa, "display_name", "") or lid),
                    type="SERVICE_ACCOUNT",
                    email=sa_email,
                    unique_id=str(getattr(sa, "unique_id", "") or ""),
                    resource_name=f"//iam.googleapis.com/{sa_res_name}",
                    disabled=bool(getattr(sa, "disabled", False)),
                    protected=lid in {"controller", "document"},
                    iam_policy=sa_pol,
                    labels={"aegistwin-lab": "true"},
                    discovery_status="complete",
                )
            )
        except Exception as exc:  # noqa: BLE001
            discovery_complete = False
            warnings.append(f"Failed discovering service account {sa_email}: {type(exc).__name__}")
            identities.append(
                Identity(
                    id=lid,
                    name=lid,
                    type="SERVICE_ACCOUNT",
                    email=sa_email,
                    resource_name=f"//iam.googleapis.com/{sa_res_name}",
                    protected=lid in {"controller", "document"},
                    discovery_status="failed",
                    warnings=[f"{type(exc).__name__}: {str(exc)[:150]}"],
                )
            )

    # 3. Cloud Storage buckets + ownership check + UBLA/PAP + IAM policies
    resources: list[Resource] = []
    for lid, b_type, critical in (("sensitive-bucket", "GCS_BUCKET", True), ("report-bucket", "GCS_BUCKET", False)):
        b_name = lab.names.get(lid, "")
        if not b_name:
            discovery_complete = False
            warnings.append(f"Bucket logical ID '{lid}' is unconfigured.")
            continue
        try:
            bucket = gcs.get_bucket(b_name)
            if bucket.project_number and str(bucket.project_number) != project_number:
                raise RuntimeError(
                    f"Bucket {b_name} belongs to project #{bucket.project_number}, not configured lab project #{project_number}!"
                )
            iam_cfg = bucket.iam_configuration
            ubla = bool(getattr(iam_cfg, "uniform_bucket_level_access_enabled", False))
            pap = str(getattr(iam_cfg, "public_access_prevention", "") or "unspecified").lower()
            if not ubla:
                warnings.append(f"Bucket {b_name} does not have uniform bucket-level access enabled.")
            if pap != "enforced":
                warnings.append(f"Bucket {b_name} does not have enforced public access prevention ({pap}).")
            b_pol_raw = bucket.get_iam_policy(requested_policy_version=3)
            bindings = []
            for raw_b in b_pol_raw.bindings:
                cond_dict = raw_b.get("condition")
                cond = IamCondition(**cond_dict) if isinstance(cond_dict, dict) and cond_dict.get("expression") else None
                b_obj = IamBinding(role=str(raw_b["role"]), members=sorted(str(m) for m in raw_b.get("members", [])), condition=cond)
                bindings.append(b_obj)
                _role_definition_from_iam(iam_admin, b_obj.role, known_roles, warnings)
            b_pol = IamPolicy(
                resource_name=f"//storage.googleapis.com/projects/_/buckets/{b_name}",
                target_type="bucket",
                target_id=lid,
                bindings=bindings,
                etag=str(getattr(b_pol_raw, "etag", "") or ""),
                version=int(getattr(b_pol_raw, "version", 3) or 3),
            )
            objects = sorted(blob.name for blob in gcs.list_blobs(b_name, max_results=50))
            resources.append(
                Resource(
                    id=lid,
                    name=b_name,
                    type="GCS_BUCKET",
                    resource_name=f"//storage.googleapis.com/projects/_/buckets/{b_name}",
                    parent=f"projects/{pid}",
                    location=str(bucket.location or settings.gcp_region).lower(),
                    critical=critical,
                    objects=objects,
                    iam_policy=b_pol,
                    uniform_bucket_level_access=ubla,
                    public_access_prevention=pap,
                    discovery_status="complete",
                )
            )
        except Exception as exc:  # noqa: BLE001
            discovery_complete = False
            warnings.append(f"Failed discovering bucket {b_name}: {type(exc).__name__}: {str(exc)[:150]}")

    # 4. Firestore database
    fs_db_id = lab.names.get("firestore-db", "(default)")
    fs_res_name = f"//firestore.googleapis.com/projects/{pid}/databases/{fs_db_id}"
    try:
        fs_admin = firestore_admin_v1.FirestoreAdminClient(credentials=creds)
        db_obj = fs_admin.get_database(name=f"projects/{pid}/databases/{fs_db_id}")
        resources.append(
            Resource(
                id="firestore-db",
                name=fs_db_id,
                type="FIRESTORE_DATABASE",
                resource_name=fs_res_name,
                parent=f"projects/{pid}",
                location=str(getattr(db_obj, "location_id", settings.gcp_region) or settings.gcp_region),
                critical=True,
                collections=["customers"],
                discovery_status="complete",
            )
        )
    except Exception as exc:  # noqa: BLE001
        discovery_complete = False
        warnings.append(f"Failed verifying Firestore database {fs_db_id}: {type(exc).__name__}")
        resources.append(
            Resource(
                id="firestore-db",
                name=fs_db_id,
                type="FIRESTORE_DATABASE",
                resource_name=fs_res_name,
                parent=f"projects/{pid}",
                location=settings.gcp_region,
                critical=True,
                collections=["customers"],
                discovery_status="partial",
                warnings=[f"{type(exc).__name__}: {str(exc)[:150]}"],
            )
        )

    # 5. Private Cloud Run Document Service
    svc_name = lab.names.get("document-service", "")
    svc_path = f"projects/{pid}/locations/{settings.gcp_region}/services/{svc_name}"
    try:
        svc = run_client.get_service(name=svc_path)
        runtime_email = str(getattr(svc.template, "service_account", "") or "")
        runtime_id = lab.logical_for_name(runtime_email) or "document"
        svc_pol_raw = run_client.get_iam_policy(
            request=iam_policy_pb2.GetIamPolicyRequest(
                resource=svc_path,
                options=options_pb2.GetPolicyOptions(requested_policy_version=3),
            )
        )
        svc_pol = _policy_from_proto(
            svc_pol_raw,
            resource_name=f"//run.googleapis.com/{svc_path}",
            target_type="cloud_run",
            target_id="document-service",
        )
        for b in svc_pol.bindings:
            _role_definition_from_iam(iam_admin, b.role, known_roles, warnings)
        resources.append(
            Resource(
                id="document-service",
                name=svc_name,
                type="CLOUD_RUN_SERVICE",
                resource_name=f"//run.googleapis.com/{svc_path}",
                parent=f"projects/{pid}/locations/{settings.gcp_region}",
                location=settings.gcp_region,
                critical=False,
                runtime_service_account=runtime_id,
                service_url=str(getattr(svc, "uri", "") or settings.document_service_url),
                iam_policy=svc_pol,
                discovery_status="complete",
            )
        )
    except Exception as exc:  # noqa: BLE001
        discovery_complete = False
        warnings.append(f"Failed discovering Cloud Run service {svc_name}: {type(exc).__name__}")

    # 6. Deny policies (v2)
    deny_policies, deny_readable = _discover_deny_policies(creds, project_number, warnings)
    if not deny_readable:
        advisories.append("Project-level IAM v2 Deny Policies could not be read; deny-policy state is conservative UNKNOWN.")
        org_vis = "unavailable"
    elif org_vis == "unknown":
        # Ancestor IAM, deny and PAB policies have not been discovered.
        org_vis = "unavailable"

    from ..core.lab_model import services as lab_services

    # PAB policies bind to principal sets, not resource ancestry. This adapter
    # cannot yet enumerate every applicable principal-set binding; an empty
    # local list is therefore not proof that no boundary applies.
    warnings.append("Principal Access Boundary bindings have not been discovered; authorization is UNKNOWN.")
    if org_vis in ("complete", "standalone_no_org"):
        org_vis = "partial"
    return Environment(
        provider="gcp",
        mode="gcp",
        environment_id=settings.environment_id,
        project_id=pid,
        project_number=project_number,
        region=settings.gcp_region,
        hierarchy=hierarchy,
        project_iam_policy=project_policy or IamPolicy(),
        identities=identities,
        resources=resources,
        role_definitions=known_roles,
        deny_policies=deny_policies,
        services=list(lab_services()),
        services_running=True,
        ancestry_status=ancestry_status,
        guardrail_visibility=org_vis,
        discovery_complete=discovery_complete,
        discovery_status="complete" if discovery_complete else "partial",
        warnings=warnings,
        advisories=advisories,
        discovered_at=utcnow(),
    )
