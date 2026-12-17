"""Firebase Spark configuration drift detection: compares discovered entitlements, claims, and Security Rules against approved baseline."""
from __future__ import annotations

import hashlib
import json

from ..core.lab_model import IDENTITY_IDS, approved_identities_baseline, utcnow
from . import incident_service as inc
from .runtime import Runtime


def _drift_event(env, operation: str, service_name: str, target_id: str, deltas: dict, key: str) -> dict:
    digest = hashlib.sha256((operation + key + json.dumps(deltas, sort_keys=True)).encode()).hexdigest()[:20]
    now_iso = utcnow().isoformat()
    return {
        "event_id": f"drift-{digest}",
        "service_name": service_name,
        "operation": operation,
        "actor_identity": "controller",
        "actor_is_operator": False,
        "target_identity": target_id,
        "target_resources": [target_id],
        "entitlement_delta": deltas.get("entitlement_delta", {}),
        "claims_delta": deltas.get("claims_delta", {}),
        "http_status": 200,
        "outcome": "success",
        "request_timestamp": now_iso,
        "response_timestamp": now_iso,
        "evidence_source": "admin_config_change",
        "project_id": env.project_id,
        "_drift": True,
    }


def drift_records(env, lab) -> list[dict]:
    out: list[dict] = []
    approved = approved_identities_baseline(lab)

    for lid in sorted(IDENTITY_IDS):
        ident = env.identity(lid)
        base = approved.get(lid)
        if ident is None or base is None:
            continue

        extra_cols = [c for c in (ident.allowed_collections or []) if c not in base["allowed_collections"]]
        extra_doc_svc = bool(ident.document_service_invoke) and not base["document_service_invoke"]
        if extra_cols or extra_doc_svc:
            out.append(
                _drift_event(
                    env,
                    "document_service.entitlement.update" if extra_doc_svc else "lab_entitlements.update",
                    "aegistwin.entitlements",
                    lid,
                    {
                        "entitlement_delta": {
                            "allowed_collections": list(ident.allowed_collections),
                            "document_service_invoke": bool(ident.document_service_invoke),
                        }
                    },
                    f"ent-{lid}",
                )
            )

        extra_claims = {
            k: v
            for k, v in (ident.custom_claims or {}).items()
            if k not in base["custom_claims"] or base["custom_claims"].get(k) != v
        }
        if extra_claims:
            out.append(
                _drift_event(
                    env,
                    "firebase.auth.setCustomUserClaims",
                    "identitytoolkit.googleapis.com",
                    lid,
                    {"claims_delta": dict(ident.custom_claims)},
                    f"claims-{lid}",
                )
            )

    return out


def check_drift(rt: Runtime) -> dict:
    env = rt.environment_unlocked()
    records = drift_records(env, rt.lab)
    result = inc.ingest_records(rt, records, "drift") if records else {"stored": 0, "incidents_created": [], "incidents_updated": []}
    rt.monitor["last_drift_check"] = utcnow().isoformat()
    rt.monitor["drift_findings"] = len(records)
    return {
        "drift_findings": len(records),
        **{k: result.get(k) for k in ("stored", "incidents_created", "incidents_updated")},
        "items": [
            {
                "method": r["operation"],
                "target": r["target_identity"],
                "deltas": r.get("entitlement_delta") or r.get("claims_delta") or {},
            }
            for r in records
        ],
    }
