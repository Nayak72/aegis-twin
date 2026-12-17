"""Deterministic comparison of two Cytoscape digital twin snapshots with Firebase Spark containment semantics."""
from __future__ import annotations

COMPARED_NODE_FIELDS = ("status", "credential_active", "exposed", "compromised", "on_path")
COMPARED_EDGE_FIELDS = ("status", "actions", "on_path")
ATTACK_TYPES = {"CAN_IMPERSONATE", "HAS_SESSION", "CAN_READ", "CAN_WRITE", "CAN_INVOKE", "EXPOSES_DATA"}


def _index(graph: dict | None, group: str) -> dict[str, dict]:
    return {e["data"]["id"]: e["data"] for e in (graph or {}).get(group, [])}


def _ops_for(edge: dict, nodes_before: dict, ops: list[dict]) -> list[dict]:
    src = edge["source"]
    principals = {src}
    src_node = nodes_before.get(src) or {}
    if src_node.get("type") == "AUTH_SESSION" and src_node.get("issued_to"):
        principals.add(src_node["issued_to"])
    out = []
    for o in ops:
        op_kind = o.get("op")
        if op_kind in ("restrict_firebase_sessions", "restore_firestore_rules", "remove_firestore_rule_grant"):
            if o.get("target") in principals or op_kind in ("restore_firestore_rules", "remove_firestore_rule_grant"):
                out.append(o)
        elif op_kind in (
            "revoke_collection_entitlement",
            "restore_user_entitlements",
            "revoke_firebase_claim",
            "restore_firebase_claims",
            "revoke_document_service_access",
            "set_firebase_user_enabled",
        ):
            if o.get("target") in principals | {edge["target"]}:
                out.append(o)
    return out


def _traversable(edge: dict | None, nodes: dict) -> bool:
    if not edge or edge.get("tombstone") or edge.get("type") not in ATTACK_TYPES or edge.get("status") != "allow":
        return False
    src = nodes.get(edge["source"]) or {}
    return src.get("credential_active", True) is not False


def _classify_removed(edge: dict, nb: dict, na: dict, ops: list[dict], discovery_complete: bool) -> tuple[str, str, dict | None]:
    if not discovery_complete:
        return "UNKNOWN", "discovery of the later snapshot was incomplete; absence is not evidence of containment", None
    if edge["source"] not in na or edge["target"] not in na:
        return "RESOURCE_UNAVAILABLE", "confirmed absent from a complete later snapshot", None
    src_after = na.get(edge["source"]) or {}
    if src_after.get("status") == "expired":
        return "SESSION_EXPIRED", "the Firebase ID token expired", None
    if src_after.get("status") == "disabled":
        sa_op = next((o for o in _ops_for(edge, nb, ops) if o.get("op") == "set_firebase_user_enabled" and o.get("enabled") is False), None)
        return "BLOCKED", "Firebase authentication identity disabled", sa_op
    if src_after.get("status") == "contained":
        sess_op = next((o for o in _ops_for(edge, nb, ops) if o.get("op") == "restrict_firebase_sessions"), None)
        return "BLOCKED", "retained Firebase session blocked by session_controls", sess_op
    for op in _ops_for(edge, nb, ops):
        k = op.get("op")
        if k == "restrict_firebase_sessions":
            return "BLOCKED", f"session_controls restriction applied to {op.get('target')}", op
        if k == "revoke_collection_entitlement":
            return "REMOVED", f"collection entitlement '{op.get('collection')}' removed from {op.get('target')}", op
        if k == "revoke_firebase_claim":
            return "REMOVED", f"custom claim '{op.get('claim_key')}' removed from {op.get('target')}", op
        if k == "revoke_document_service_access":
            return "REMOVED", f"Document Service invocation entitlement removed from {op.get('target')}", op
        if k in ("restore_user_entitlements", "restore_firebase_claims", "restore_firestore_rules"):
            return "REMOVED", f"approved Firebase baseline restored ({k})", op
        if k == "set_firebase_user_enabled" and op.get("enabled") is False:
            return "BLOCKED", f"Firebase user {op.get('target')} disabled", op
    return "PERMISSION_CHANGED", "no longer authorized; not attributable to a planned operation", None


def _exposure_state(nid: str, nodes: dict, analysis: dict | None, discovery_complete: bool) -> str:
    if analysis is not None:
        if nid in (analysis.get("reachable_critical") or []):
            return "REACHABLE"
        if nid in (analysis.get("unknown_critical") or []):
            return "UNKNOWN"
    elif (nodes.get(nid) or {}).get("exposed"):
        return "REACHABLE"
    if not discovery_complete:
        return "UNKNOWN"
    return "NOT_REACHABLE"


TRANSITION = {
    ("REACHABLE", "REACHABLE"): "still_exposed",
    ("REACHABLE", "NOT_REACHABLE"): "no_longer_reachable",
    ("NOT_REACHABLE", "REACHABLE"): "newly_exposed",
    ("UNKNOWN", "REACHABLE"): "newly_exposed",
    ("UNKNOWN", "NOT_REACHABLE"): "no_longer_reachable",
}


def graph_diff(
    before: dict | None,
    after: dict | None,
    ops: list[dict] | None = None,
    discovery_complete: bool = True,
    evidence_quality: str = "modelled",
    before_analysis: dict | None = None,
    after_analysis: dict | None = None,
    guardrail_visibility: str = "standalone_no_org",
    authorization_uncertainty: list[str] | None = None,
) -> dict:
    ops = ops or []
    bn, an = _index(before, "nodes"), _index(after, "nodes")
    be, ae = _index(before, "edges"), _index(after, "edges")
    changed_nodes = sorted(n for n in bn.keys() & an.keys() if any(bn[n].get(f) != an[n].get(f) for f in COMPARED_NODE_FIELDS))
    changed_edges = sorted(e for e in be.keys() & ae.keys() if any(be[e].get(f) != ae[e].get(f) for f in COMPARED_EDGE_FIELDS))
    removed_edges = sorted(be.keys() - ae.keys())
    added_edges = sorted(ae.keys() - be.keys())

    rel = []
    for eid in sorted(be.keys() | ae.keys()):
        b, a = be.get(eid), ae.get(eid)
        tb, ta = _traversable(b, bn), _traversable(a, an)
        op = None
        if b and not a:
            kind, reason, op = _classify_removed(b, bn, an, ops, discovery_complete)
        elif a and not b:
            kind, reason = "ADDED", "relationship present only in the later snapshot"
        elif not discovery_complete and tb and not ta:
            kind, reason = "UNKNOWN", "later snapshot is incomplete"
        elif b.get("status") != a.get("status") and "unknown" in (b.get("status"), a.get("status")):
            kind, reason = "UNKNOWN", f"authorization {b.get('status')} → {a.get('status')}"
        elif tb and not ta and (an.get(a["source"]) or {}).get("credential_active") is False:
            sa_op = next((o for o in _ops_for(a, bn, ops) if o.get("op") in ("set_firebase_user_enabled", "set_service_account_enabled")), None)
            if sa_op:
                kind, reason, op = "BLOCKED", "Firebase identity disabled", sa_op
            else:
                st = (an.get(a["source"]) or {}).get("status")
                kind = "SESSION_EXPIRED" if st == "expired" else ("BLOCKED" if st == "sa_disabled" else "PERMISSION_CHANGED")
                reason = "source credential no longer active"
        elif eid in changed_edges:
            kind, reason = "PERMISSION_CHANGED", "status or actions changed"
        else:
            kind, reason = "UNCHANGED", ""
        d = b or a
        rel.append(
            {
                "edge_id": eid,
                "relationship_type": d.get("type"),
                "source": d.get("source"),
                "target": d.get("target"),
                "before_status": b.get("status") if b else None,
                "after_status": a.get("status") if a else None,
                "change_type": kind,
                "change_reason": reason,
                "supporting_operation": ({k: op.get(k) for k in ("op", "target", "role", "member") if op.get(k) is not None} if op else None),
                "evidence_quality": evidence_quality,
                "traversable_before": tb,
                "traversable_after": ta,
                "attack_edge": d.get("type") in ATTACK_TYPES,
            }
        )

    node_changes = []
    for nid in sorted(bn.keys() | an.keys()):
        b, a = bn.get(nid) or {}, an.get(nid) or {}
        critical = b.get("critical") or a.get("critical") or b.get("exposed") or a.get("exposed")
        if not critical:
            exposure, sb, sa = None, None, None
        else:
            sb = _exposure_state(nid, bn, before_analysis, True)
            sa = "UNKNOWN" if (nid not in an and not discovery_complete) else _exposure_state(nid, an, after_analysis, discovery_complete)
            exposure = "unknown" if sa == "UNKNOWN" else TRANSITION.get((sb, sa), "unchanged")
        node_changes.append(
            {
                "id": nid,
                "type": (a or b).get("type"),
                "exposure": exposure,
                "exposure_before": sb,
                "exposure_after": sa,
                "status_before": b.get("status"),
                "status_after": a.get("status"),
            }
        )
    services = [n for n in node_changes if n["type"] in ("APPLICATION_SERVICE", "BUSINESS_SERVICE") and n["status_before"] != n["status_after"]]
    counts_by_kind: dict[str, int] = {}
    for r in rel:
        counts_by_kind[r["change_type"]] = counts_by_kind.get(r["change_type"], 0) + 1
    return {
        "added_nodes": sorted(an.keys() - bn.keys()),
        "removed_nodes": sorted(bn.keys() - an.keys()),
        "changed_nodes": changed_nodes,
        "added_edges": added_edges,
        "removed_edges": removed_edges,
        "changed_edges": changed_edges,
        "removed_attack_edges": [e for e in removed_edges if be[e].get("attack_edge")],
        "relationship_changes": [r for r in rel if r["change_type"] != "UNCHANGED"],
        "node_changes": [n for n in node_changes if n["exposure"] not in (None, "unchanged") or n["status_before"] != n["status_after"]],
        "service_changes": services,
        "exposure": {
            "before": sorted(n["id"] for n in node_changes if n["exposure_before"] == "REACHABLE"),
            "after": sorted(n["id"] for n in node_changes if n["exposure_after"] == "REACHABLE"),
            "unknown_after": sorted(n["id"] for n in node_changes if n["exposure_after"] == "UNKNOWN"),
        },
        "discovery_complete": discovery_complete,
        "evidence_quality": evidence_quality,
        "guardrail_visibility": guardrail_visibility,
        "authorization_uncertainty": list(authorization_uncertainty or [])[:10],
        "guardrail_note": None
        if guardrail_visibility in ("complete", "standalone_no_org")
        else "Firestore Security Rules or entitlement visibility is incomplete: reachable exposures remain upper bounds.",
        "counts": {
            "nodes_before": len(bn),
            "nodes_after": len(an),
            "edges_before": len(be),
            "edges_after": len(ae),
            "added_edges": len(added_edges),
            "removed_edges": len(removed_edges),
            "changed_edges": len(changed_edges),
            "added_nodes": len(an.keys() - bn.keys()),
            "removed_nodes": len(bn.keys() - an.keys()),
            "changed_nodes": len(changed_nodes),
            "by_change_type": counts_by_kind,
        },
    }


def diff_overlay(before: dict | None, after: dict | None, diff: dict | None = None) -> dict:
    diff = diff or graph_diff(before, after)
    be = _index(before, "edges")
    bn = _index(before, "nodes")
    reasons = {r["edge_id"]: r for r in diff.get("relationship_changes", [])}
    added_e, changed_e = set(diff["added_edges"]), set(diff["changed_edges"])
    added_n, changed_n = set(diff["added_nodes"]), set(diff["changed_nodes"])
    exposure = {n["id"]: n.get("exposure_after") for n in diff.get("node_changes", []) if n.get("exposure_after")}
    nodes = [
        {
            "data": {
                **n["data"],
                "diff": "added" if n["data"]["id"] in added_n else ("changed" if n["data"]["id"] in changed_n else "unchanged"),
                **({"exposure_state": exposure[n["data"]["id"]]} if n["data"]["id"] in exposure else {}),
            }
        }
        for n in (after or {}).get("nodes", [])
    ]
    present = {n["data"]["id"] for n in nodes}
    for nid in diff["removed_nodes"]:
        nodes.append({"data": {**bn[nid], "diff": "removed", "tombstone": True, "exposed": False, "compromised": False, "on_path": False}})
        present.add(nid)
    edges = []
    for e in (after or {}).get("edges", []):
        eid = e["data"]["id"]
        r = reasons.get(eid)
        edges.append(
            {
                "data": {
                    **e["data"],
                    "diff": "added" if eid in added_e else ("changed" if eid in changed_e else "unchanged"),
                    **(
                        {
                            "change_type": r["change_type"],
                            "change_reason": r["change_reason"],
                            "traversable": r["traversable_after"],
                            "evidence_quality": r["evidence_quality"],
                        }
                        if r
                        else {}
                    ),
                }
            }
        )
    for eid in diff["removed_edges"]:
        d = be[eid]
        r = reasons.get(eid) or {}
        if d["source"] in present and d["target"] in present:
            edges.append(
                {
                    "data": {
                        **d,
                        "diff": "removed",
                        "tombstone": True,
                        "traversable": False,
                        "on_path": False,
                        "change_type": r.get("change_type", "REMOVED"),
                        "change_reason": r.get("change_reason"),
                        "supporting_operation": r.get("supporting_operation"),
                        "evidence_quality": r.get("evidence_quality"),
                    }
                }
            )
    return {"nodes": nodes, "edges": edges}
