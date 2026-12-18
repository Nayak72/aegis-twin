"""Cloud Firestore + Firebase Auth + Security Rules live environment discovery."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re
from typing import Any

from ..config import REPO_ROOT, Settings
from ..core.lab_model import (
    IDENTITY_IDS,
    LabMap,
    approved_document_service_policy,
    approved_security_rules,
    firebase_lab_map,
    services as lab_services,
    utcnow,
)
from ..core.parallel import independent_reads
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


def list_firestore_docs_map_admin(sess, project_id: str, db: str, collection: str, page_size: int = 25) -> dict[str, dict[str, Any]]:
    url = f"{FIRESTORE_BASE}/projects/{project_id}/databases/{db}/documents/{collection}"
    out: dict[str, dict[str, Any]] = {}
    page_token = None
    while True:
        params = {"pageSize": page_size}
        if page_token:
            params["pageToken"] = page_token
        resp = sess.get(url, params=params, timeout=10)
        if resp.status_code != 200:
            raise RuntimeError(f"Firestore listing {collection} failed: HTTP {resp.status_code}")
        payload = resp.json()
        for d in payload.get("documents") or []:
            name = str(d.get("name") or "")
            if name:
                out[name.rsplit("/", 1)[-1]] = decode_firestore_doc(d)
        page_token = payload.get("nextPageToken")
        if not page_token:
            break
    return out


def list_firestore_doc_ids_admin(sess, project_id: str, db: str, collection: str, page_size: int = 25) -> list[str]:
    return list(list_firestore_docs_map_admin(sess, project_id, db, collection, page_size=page_size).keys())


def _canonical_rules_text(source_content: str) -> str:
    return "\n".join(
        line.strip()
        for line in source_content.splitlines()
        if line.strip() and not line.strip().startswith("//")
    )


def _approved_rules_sha256() -> tuple[str, str]:
    rules_path = REPO_ROOT / "firestore.rules"
    if not rules_path.exists():
        return "", ""
    canon = _canonical_rules_text(rules_path.read_text(encoding="utf-8"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16], canon


def parse_deployed_security_rules(source_content: str, approved: SecurityRulesPolicy, ruleset_name: str) -> SecurityRulesPolicy:
    """Parse deployed `firestore.rules` via canonical hash comparison + structural drift detection."""
    normalized = _canonical_rules_text(source_content)
    deployed_hash = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16] if normalized else ""
    expected_hash, _ = _approved_rules_sha256()
    unparsed: list[str] = []

    # Check explicit public wildcards first
    if re.search(r"allow\s+(read|write|get|list|create|update|delete)\s*:\s*if\s+true", normalized):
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
    for m in re.finditer(r"(?m)^\s*match\s+(.+?)\s*\{$", normalized):
        path = m.group(1).strip()
        if path not in known_matches:
            unparsed.append(f"Unrecognized match block: {path}")

    # Enforce strict source equivalence against approved baseline ruleset (prevents hidden rule-body drift)
    if expected_hash and deployed_hash != expected_hash:
        unparsed.append(
            f"Deployed Security Ruleset hash ({deployed_hash}) differs from approved baseline ({expected_hash}); rules drift detected."
        )

    rules: list[FirestoreRule] = []
    if not unparsed:
        rules = [r.model_copy(deep=True) for r in approved.rules]
    return SecurityRulesPolicy(
        ruleset_name=ruleset_name,
        etag=f"{ruleset_name.rsplit('/', 1)[-1]}:{deployed_hash}" if ruleset_name else deployed_hash,
        rules_version="2",
        default_deny=not bool(unparsed),
        rules=rules,
        unparsed_statements=unparsed,
    )


def _read_rules(settings: Settings):
    # The source request depends on the release. Fetch both on the same worker.
    sess = admin_session(settings)
    release = sess.get(
        f"{FIREBASERULES_BASE}/projects/{settings.firebase_project_id}/releases/cloud.firestore",
        timeout=10,
    )
    if release.status_code != 200:
        return release, "", None
    name = str(release.json().get("rulesetName") or "")
    return release, name, sess.get(f"{FIREBASERULES_BASE}/{name}", timeout=10)


def discover_environment(
    settings: Settings,
    lab: LabMap | None = None,
    *,
    operator_check: dict[str, Any] | None = None,
) -> Environment:
    """Discover real Firebase Authentication users, Firestore entitlements/sessions, Security Rules, and collections."""
    lab = lab or firebase_lab_map(settings)
    pid = settings.firebase_project_id
    db = settings.firestore_database or "(default)"
    warnings: list[str] = []
    advisories: list[str] = []

    op_check = operator_check or validate_operator(settings, lab)
    if op_check.get("status") != "PASS":
        raise RuntimeError(op_check.get("detail") or "Firebase operator verification failed")
    if not op_check.get("location"):
        raise RuntimeError("Firestore database location was not verified.")
    lab.region = str(op_check["location"])

    # All reads are fresh. Each worker obtains its own ADC HTTP session.
    # Assemble identities and update LabMap only on the calling thread.
    emails = [lab.identity_email(lid) for lid in IDENTITY_IDS]

    def controls(collection):
        return list_firestore_docs_map_admin(admin_session(settings), pid, db, collection)

    def ids(collection):
        return list_firestore_doc_ids_admin(admin_session(settings), pid, db, collection)

    (release, auth_users, users_map, ent_map, ctrl_map,
     rep_ids, cust_ids, sens_ids, policy) = independent_reads([
        lambda: _read_rules(settings),
        lambda: lookup_users_by_email(settings, emails),
        lambda: controls("lab_users"),
        lambda: controls("lab_entitlements"),
        lambda: controls("session_controls"),
        lambda: ids("reporting_assets"),
        lambda: ids("customer_records"),
        lambda: ids("sensitive_documents"),
        lambda: get_firestore_doc_admin(admin_session(settings), pid, db, "lab_configuration", "document_service_policy"),
    ])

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
        for collection, documents in (("lab_users", users_map), ("lab_entitlements", ent_map), ("session_controls", ctrl_map)):
            if uid not in documents:
                warnings.append(f"Required {collection} document for laboratory identity '{lid}' is missing; provision the laboratory before proceeding.")
        ent_doc = ent_map.get(uid) or {}
        ctrl_doc = ctrl_map.get(uid) or {}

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
    rel_resp, ruleset_name, rs_resp = release
    if rel_resp.status_code != 200:
        guardrail_vis = "unavailable"
        advisories.append(f"Could not read deployed Firestore Security Rules release (HTTP {rel_resp.status_code}).")
        sec_rules = SecurityRulesPolicy(ruleset_name="", unparsed_statements=["Security Rules release unavailable"])
    else:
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
    ds_cfg = policy or {}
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
        firestore_database=db,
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
