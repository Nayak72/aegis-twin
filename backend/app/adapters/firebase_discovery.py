"""Cloud Firestore + Firebase Auth + Security Rules live environment discovery."""
from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any

from ..config import Settings
from ..core.lab_model import (
    IDENTITY_IDS,
    LabMap,
    approved_document_service_policy,
    approved_security_rules,
    firebase_lab_map,
    services as lab_services,
    utcnow,
)
from ..schemas import (
    DocumentServicePolicy,
    Environment,
    FirestoreRule,
    Identity,
    Resource,
    SecurityRulesPolicy,
)
from .firebase_auth import (
    FIREBASERULES_BASE,
    FIRESTORE_BASE,
    admin_session,
    lookup_users_by_email,
    validate_operator,
)


def decode_firestore_value(v: dict[str, Any]) -> Any:
    if "stringValue" in v:
        return v["stringValue"]
    if "booleanValue" in v:
        return bool(v["booleanValue"])
    if "integerValue" in v:
        return int(v["integerValue"])
    if "doubleValue" in v:
        return float(v["doubleValue"])
    if "nullValue" in v:
        return None
    if "arrayValue" in v:
        return [decode_firestore_value(item) for item in (v["arrayValue"].get("values") or [])]
    if "mapValue" in v:
        return {k: decode_firestore_value(val) for k, val in (v["mapValue"].get("fields") or {}).items()}
    return None


def encode_firestore_value(val: Any) -> dict[str, Any]:
    if val is None:
        return {"nullValue": None}
    if isinstance(val, bool):
        return {"booleanValue": val}
    if isinstance(val, int):
        return {"integerValue": str(val)}
    if isinstance(val, float):
        return {"doubleValue": val}
    if isinstance(val, str):
        return {"stringValue": val}
    if isinstance(val, list):
        return {"arrayValue": {"values": [encode_firestore_value(x) for x in val]}}
    if isinstance(val, dict):
        return {"mapValue": {"fields": {str(k): encode_firestore_value(v) for k, v in val.items()}}}
    return {"stringValue": str(val)}


def decode_firestore_doc(doc: dict[str, Any]) -> dict[str, Any]:
    fields = doc.get("fields") or {}
    return {k: decode_firestore_value(v) for k, v in fields.items()}


def get_firestore_doc_admin(sess, project_id: str, db: str, collection: str, doc_id: str) -> dict[str, Any] | None:
    url = f"{FIRESTORE_BASE}/projects/{project_id}/databases/{db}/documents/{collection}/{doc_id}"
    resp = sess.get(url, timeout=10)
    if resp.status_code == 404:
        return None
    if resp.status_code != 200:
        raise RuntimeError(f"Firestore GET {collection}/{doc_id} failed: HTTP {resp.status_code}")
    return decode_firestore_doc(resp.json())


def list_firestore_doc_ids_admin(sess, project_id: str, db: str, collection: str, page_size: int = 25) -> list[str]:
    url = f"{FIRESTORE_BASE}/projects/{project_id}/databases/{db}/documents/{collection}"
    resp = sess.get(url, params={"pageSize": page_size}, timeout=10)
    if resp.status_code != 200:
        return []
    docs = resp.json().get("documents") or []
    return [str(d["name"]).rsplit("/", 1)[-1] for d in docs if d.get("name")]


def parse_deployed_security_rules(source_content: str, approved: SecurityRulesPolicy, ruleset_name: str) -> SecurityRulesPolicy:
    """Parse deployed `firestore.rules` cleanly against known approved rules; preserve uncertainty for unrecognized rules."""
    normalized = "\n".join(line.strip() for line in source_content.splitlines() if line.strip() and not line.strip().startswith("//"))
    unparsed: list[str] = []

    # Check explicit public wildcards first
    if re.search(r"allow\s+(read|write|get|list)\s*:\s*if\s+true", normalized):
        unparsed.append("Deployed Security Rules contain an explicit public 'if true' grant.")

    # Verify core baseline match blocks exist
    expected_blocks = [
        "match /reporting_assets/{docId}",
        "match /customer_records/{customerId}",
        "match /sensitive_documents/{docId}",
        "match /{document=**}",
    ]
    missing = [blk for blk in expected_blocks if blk not in normalized]
    if missing:
        unparsed.append(f"Deployed ruleset missing baseline blocks: {', '.join(missing)}")

    # Detect unexpected match collections beyond the laboratory ruleset
    known_matches = {
        "/databases/{database}/documents",
        "/lab_users/{uid}",
        "/lab_entitlements/{uid}",
        "/session_controls/{uid}",
        "/lab_configuration/{docId}",
        "/reporting_assets/{docId}",
        "/customer_records/{customerId}",
        "/sensitive_documents/{docId}",
        "/{document=**}",
    }
    for m in re.finditer(r"match\s+([^\s{]+)\s*\{", normalized):
        path = m.group(1)
        if path not in known_matches:
            unparsed.append(f"Unrecognized match block: {path}")

    rules: list[FirestoreRule] = []
    if not unparsed:
        rules = [r.model_copy(deep=True) for r in approved.rules]
    return SecurityRulesPolicy(
        ruleset_name=ruleset_name,
        etag=ruleset_name.rsplit("/", 1)[-1] if ruleset_name else "",
        rules_version="2",
        default_deny=True,
        rules=rules,
        unparsed_statements=unparsed,
    )


def discover_environment(settings: Settings, lab: LabMap | None = None) -> Environment:
    """Discover real Firebase Authentication users, Firestore entitlements/sessions, Security Rules, and collections."""
    lab = lab or firebase_lab_map(settings)
    pid = settings.firebase_project_id
    db = settings.firestore_database or "(default)"
    warnings: list[str] = []
    advisories: list[str] = []

    op_check = validate_operator(settings, lab)
    if op_check.get("status") != "PASS":
        raise RuntimeError(op_check.get("detail") or "Firebase operator verification failed")

    sess = admin_session(settings)

    # 1. Lookup designated lab Firebase Auth users
    emails = [lab.identity_email(lid) for lid in IDENTITY_IDS]
    auth_users = lookup_users_by_email(settings, emails)

    identities: list[Identity] = []
    for lid in IDENTITY_IDS:
        info = lab.identities[lid]
        em = info["email"].lower()
        u = auth_users.get(em)
        if u is None:
            warnings.append(f"Synthetic Firebase user '{em}' has not been provisioned yet (run scripts/setup_firebase.py).")
            identities.append(
                Identity(
                    id=lid,
                    name=info["name"],
                    email=info["email"],
                    uid="",
                    resource_name=f"projects/{pid}/auth/users/unprovisioned-{lid}",
                    disabled=True,
                    email_verified=False,
                    custom_claims={},
                    allowed_collections=[],
                    document_service_invoke=False,
                    protected=bool(info["protected"]),
                    discovery_status="partial",
                    warnings=[f"User {em} missing in Firebase Authentication"],
                )
            )
            continue

        uid = u["uid"]
        lab.register_uid(lid, uid)
        ent_doc = get_firestore_doc_admin(sess, pid, db, "lab_entitlements", uid) or {}
        ctrl_doc = get_firestore_doc_admin(sess, pid, db, "session_controls", uid) or {}

        allowed_cols = [str(c) for c in (ent_doc.get("allowed_collections") or [])]
        doc_svc_inv = bool(ent_doc.get("document_service_invoke", False))
        ent_disabled = bool(ent_doc.get("disabled", False)) or bool(ctrl_doc.get("disabled", False))
        min_auth_time = int(ctrl_doc.get("min_auth_time") or 0)
        block_elev = bool(ctrl_doc.get("block_elevated_claims", False))
        valid_since_ts = int(u.get("valid_since") or 0)

        identities.append(
            Identity(
                id=lid,
                name=info["name"],
                email=u["email"],
                uid=uid,
                resource_name=f"projects/{pid}/auth/users/{uid}",
                disabled=bool(u["disabled"] or ent_disabled),
                email_verified=bool(u["email_verified"]),
                custom_claims=dict(u["custom_claims"]),
                allowed_collections=allowed_cols,
                document_service_invoke=doc_svc_inv,
                session_min_auth_time=min_auth_time,
                block_elevated_claims=block_elev,
                tokens_valid_after=datetime.fromtimestamp(valid_since_ts, tz=timezone.utc) if valid_since_ts else None,
                protected=bool(info["protected"]),
                description=info.get("description", ""),
            )
        )

    # 2. Discover Firestore collection documents (bounded read)
    rep_ids = list_firestore_doc_ids_admin(sess, pid, db, "reporting_assets", page_size=25)
    cust_ids = list_firestore_doc_ids_admin(sess, pid, db, "customer_records", page_size=25)
    sens_ids = list_firestore_doc_ids_admin(sess, pid, db, "sensitive_documents", page_size=25)
    if not rep_ids or not cust_ids or not sens_ids:
        warnings.append("One or more synthetic Firestore collections are empty; run scripts/setup_firebase.py.")

    docs_by_rid = {
        "reporting-assets": rep_ids,
        "customer-records": cust_ids,
        "sensitive-documents": sens_ids,
        "document-service": [],
    }
    resources: list[Resource] = []
    for rid, rm in lab.resources.items():
        kwargs: dict[str, Any] = {
            "id": rid,
            "name": rm["name"],
            "type": rm["type"],
            "resource_name": rm["resource_name"],
            "project_id": pid,
            "location": op_check.get("location") or rm["location"],
            "parent": rm["parent"],
            "criticality": rm["criticality"],
            "critical": rm["critical"],
            "protected": rm["protected"],
            "monitoring": rm["monitoring"],
            "collection_name": rm.get("collection_name", ""),
            "document_ids": list(docs_by_rid.get(rid) or []),
        }
        if rid == "document-service":
            kwargs["runtime_identity"] = "document"
            kwargs["service_url"] = settings.local_document_service_url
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
                    "documents": sens_ids,
                },
            ]
        resources.append(Resource(**kwargs))

    # 3. Discover deployed Firestore Security Rules ruleset via Firebase Rules API
    guardrail_vis = "complete"
    approved_rules = approved_security_rules(lab)
    sec_rules = approved_rules.model_copy(deep=True)
    rel_resp = sess.get(f"{FIREBASERULES_BASE}/projects/{pid}/releases/cloud.firestore", timeout=10)
    if rel_resp.status_code != 200:
        guardrail_vis = "unavailable"
        advisories.append(f"Could not read deployed Firestore Security Rules release (HTTP {rel_resp.status_code}).")
        sec_rules = SecurityRulesPolicy(ruleset_name="", unparsed_statements=["Security Rules release unavailable"])
    else:
        ruleset_name = str(rel_resp.json().get("rulesetName") or "")
        rs_resp = sess.get(f"{FIREBASERULES_BASE}/{ruleset_name}", timeout=10)
        if rs_resp.status_code != 200:
            guardrail_vis = "partial"
            advisories.append(f"Could not fetch Firestore ruleset source {ruleset_name} (HTTP {rs_resp.status_code}).")
            sec_rules = SecurityRulesPolicy(ruleset_name=ruleset_name, unparsed_statements=["Ruleset source fetch failed"])
        else:
            files = (rs_resp.json().get("source") or {}).get("files") or []
            src_text = "\n".join(str(f.get("content") or "") for f in files)
            sec_rules = parse_deployed_security_rules(src_text, approved_rules, ruleset_name)
            if sec_rules.unparsed_statements:
                guardrail_vis = "partial"
                advisories.extend(sec_rules.unparsed_statements)

    # 4. Read local Document Service revocation watermark doc if present
    ds_policy: DocumentServicePolicy = approved_document_service_policy(lab)
    ds_cfg = get_firestore_doc_admin(sess, pid, db, "lab_configuration", "document_service_policy") or {}
    if isinstance(ds_cfg.get("revoked_before_by_uid"), dict):
        ds_policy.revoked_before_by_uid = {
            str(k): int(v) for k, v in ds_cfg["revoked_before_by_uid"].items()
        }

    discovery_complete = not warnings and guardrail_vis == "complete"
    return Environment(
        provider="firebase",
        mode="firebase",
        environment_id=lab.environment_id,
        project_id=pid,
        project_number=str(op_check.get("project_number") or settings.firebase_project_number),
        region=str(op_check.get("location") or settings.region),
        plan="spark",
        billing_required=False,
        discovered_at=utcnow(),
        discovery_status="complete" if discovery_complete else "partial",
        discovery_complete=discovery_complete,
        identities=identities,
        resources=resources,
        services=lab_services(),
        services_running=True,
        security_rules=sec_rules,
        document_service_policy=ds_policy,
        firestore_database_edition=str(op_check.get("database_edition") or "STANDARD"),
        firestore_free_tier=bool(op_check.get("free_tier", True)),
        warnings=warnings,
        advisories=advisories,
        guardrail_visibility=guardrail_vis,
    )
