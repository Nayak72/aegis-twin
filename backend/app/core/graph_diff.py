"""Deterministic comparison of two Cytoscape-format snapshots (by stable element id), with change semantics.

A missing relationship is only classified BLOCKED when a planned containment operation (explicit deny, session restriction,
disabled credential) supports it; policy restoration is REMOVED; other disappearances are PERMISSION_CHANGED, SESSION_EXPIRED,
RESOURCE_UNAVAILABLE or UNKNOWN (e.g. incomplete discovery) - never silently reported as successful containment.
"""
from __future__ import annotations

COMPARED_NODE_FIELDS = ("status", "credential_active", "exposed", "compromised", "on_path")
COMPARED_EDGE_FIELDS = ("status", "actions", "on_path")
ATTACK_TYPES = {"CAN_ASSUME", "CAN_READ", "CAN_INVOKE", "EXPOSES_DATA"}


def _index(graph: dict | None, group: str) -> dict[str, dict]:
    return {e["data"]["id"]: e["data"] for e in (graph or {}).get(group, [])}


def _is_deny(op: dict) -> bool:
    stmts = (op.get("document") or {}).get("Statement") or []
    stmts = stmts if isinstance(stmts, list) else [stmts]
    return op.get("op") == "put_inline_policy" and bool(stmts) and all(s.get("Effect") == "Deny" for s in stmts)


def _ops_for(edge: dict, nodes_before: dict, ops: list[dict]) -> list[dict]:
    src = edge["source"]
    principals = {src}
    src_node = nodes_before.get(src) or {}
    if src_node.get("type") == "ROLE_SESSION" and src_node.get("role"):
        principals.add(src_node["role"])
    return [o for o in ops if o.get("target") in principals or (o.get("op") == "put_resource_policy" and o.get("target") == edge["target"])]


def _traversable(edge: dict | None, nodes: dict) -> bool:
    if not edge or edge.get("tombstone") or edge.get("type") not in ATTACK_TYPES or edge.get("status") != "allow":
        return False
    src = nodes.get(edge["source"]) or {}
    return src.get("credential_active", True) is not False


def _classify_removed(edge: dict, nb: dict, na: dict, ops: list[dict], discovery_complete: bool) -> tuple[str, str, dict | None]:
    if edge["source"] not in na or edge["target"] not in na:
        return "RESOURCE_UNAVAILABLE", "a resource of this relationship is not present in the later snapshot", None
    if not discovery_complete:
        return "UNKNOWN", "discovery of the later snapshot was incomplete", None
    if (na.get(edge["source"]) or {}).get("status") == "expired":
        return "SESSION_EXPIRED", "the role session expired", None
    for op in _ops_for(edge, nb, ops):
        name = op.get("policy_name") or ""
        if _is_deny(op):
            if "revoke" in name:
                return "BLOCKED", "session restriction (revoke-older-sessions explicit deny)", op
            return "BLOCKED", "explicit deny (containment policy)", op
        if op.get("op") == "delete_inline_policy":
            return "REMOVED", f"policy restoration: removed non-approved policy {name}", op
        if op.get("op") == "put_inline_policy":
            return "REMOVED", f"policy restoration: approved policy {name} no longer grants it", op
        if op.get("op") == "put_trust_policy":
            return "REMOVED", "trust policy restored to the approved baseline", op
        if op.get("op") == "put_resource_policy":
            return "REMOVED", "resource policy restored to the approved baseline", op
    return "PERMISSION_CHANGED", "no longer authorized; not attributable to a planned operation", None


def graph_diff(before: dict | None, after: dict | None, ops: list[dict] | None = None, discovery_complete: bool = True,
               evidence_quality: str = "modelled") -> dict:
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
        elif b.get("status") != a.get("status") and "unknown" in (b.get("status"), a.get("status")):
            kind, reason = "UNKNOWN", f"authorization {b.get('status')} → {a.get('status')}"
        elif tb and not ta and (an.get(a["source"]) or {}).get("credential_active") is False:
            key_op = next((o for o in _ops_for(a, bn, ops) if o.get("op") == "set_access_key_status"), None)
            kind, reason, op = ("BLOCKED", "credential disabled (access key deactivated)", key_op) if key_op else (
                "SESSION_EXPIRED" if (an.get(a["source"]) or {}).get("status") == "expired" else "PERMISSION_CHANGED",
                "source credential no longer usable", None)
        elif eid in changed_edges:
            kind, reason = "PERMISSION_CHANGED", "status or actions changed"
        else:
            kind, reason = "UNCHANGED", ""
        d = b or a
        rel.append({"edge_id": eid, "relationship_type": d.get("type"), "source": d.get("source"), "target": d.get("target"),
                    "before_status": b.get("status") if b else None, "after_status": a.get("status") if a else None,
                    "change_type": kind, "change_reason": reason,
                    "supporting_operation": ({k: op.get(k) for k in ("op", "target", "policy_name")} if op else None),
                    "evidence_quality": evidence_quality, "traversable_before": tb, "traversable_after": ta,
                    "attack_edge": d.get("type") in ATTACK_TYPES})

    node_changes = []
    for nid in sorted(bn.keys() | an.keys()):
        b, a = bn.get(nid) or {}, an.get(nid) or {}
        eb, ea = bool(b.get("exposed")), bool(a.get("exposed"))
        if not (b.get("critical") or a.get("critical") or eb or ea):
            exposure = None
        elif nid not in an:
            exposure = "unknown"
        else:
            exposure = "still_exposed" if eb and ea else "no_longer_reachable" if eb else "newly_exposed" if ea else "unchanged"
        node_changes.append({"id": nid, "type": (a or b).get("type"), "exposure": exposure,
                             "status_before": b.get("status"), "status_after": a.get("status")})
    services = [n for n in node_changes if n["type"] == "APPLICATION_SERVICE" and n["status_before"] != n["status_after"]]
    counts_by_kind = {}
    for r in rel:
        counts_by_kind[r["change_type"]] = counts_by_kind.get(r["change_type"], 0) + 1
    return {
        "added_nodes": sorted(an.keys() - bn.keys()), "removed_nodes": sorted(bn.keys() - an.keys()), "changed_nodes": changed_nodes,
        "added_edges": added_edges, "removed_edges": removed_edges, "changed_edges": changed_edges,
        "removed_attack_edges": [e for e in removed_edges if be[e].get("attack_edge")],
        "relationship_changes": [r for r in rel if r["change_type"] != "UNCHANGED"],
        "node_changes": [n for n in node_changes if n["exposure"] not in (None, "unchanged") or n["status_before"] != n["status_after"]],
        "service_changes": services,
        "exposure": {"before": sorted(n for n, d in bn.items() if d.get("exposed")), "after": sorted(n for n, d in an.items() if d.get("exposed"))},
        "counts": {"nodes_before": len(bn), "nodes_after": len(an), "edges_before": len(be), "edges_after": len(ae),
                   "added_edges": len(added_edges), "removed_edges": len(removed_edges), "changed_edges": len(changed_edges),
                   "added_nodes": len(an.keys() - bn.keys()), "removed_nodes": len(bn.keys() - an.keys()),
                   "changed_nodes": len(changed_nodes), "by_change_type": counts_by_kind},
    }


def diff_overlay(before: dict | None, after: dict | None, diff: dict | None = None) -> dict:
    """The after-graph annotated for display: added/changed marked, removed edges kept as non-traversable tombstones.

    Tombstones carry no exposure/compromise flags, so exposure counts must come from the effective graph, not this overlay."""
    diff = diff or graph_diff(before, after)
    be = _index(before, "edges")
    bn = _index(before, "nodes")
    reasons = {r["edge_id"]: r for r in diff.get("relationship_changes", [])}
    added_e, changed_e = set(diff["added_edges"]), set(diff["changed_edges"])
    added_n, changed_n = set(diff["added_nodes"]), set(diff["changed_nodes"])
    nodes = [{"data": {**n["data"], "diff": "added" if n["data"]["id"] in added_n else
                       "changed" if n["data"]["id"] in changed_n else "unchanged"}} for n in (after or {}).get("nodes", [])]
    present = {n["data"]["id"] for n in nodes}
    for nid in diff["removed_nodes"]:
        nodes.append({"data": {**bn[nid], "diff": "removed", "tombstone": True, "exposed": False, "compromised": False, "on_path": False}})
        present.add(nid)
    edges = []
    for e in (after or {}).get("edges", []):
        eid = e["data"]["id"]
        r = reasons.get(eid)
        edges.append({"data": {**e["data"], "diff": "added" if eid in added_e else "changed" if eid in changed_e else "unchanged",
                               **({"change_type": r["change_type"], "change_reason": r["change_reason"], "traversable": r["traversable_after"]} if r else {})}})
    for eid in diff["removed_edges"]:
        d = be[eid]
        r = reasons.get(eid) or {}
        if d["source"] in present and d["target"] in present:
            edges.append({"data": {**d, "diff": "removed", "tombstone": True, "traversable": False, "on_path": False,
                                   "change_type": r.get("change_type", "REMOVED"), "change_reason": r.get("change_reason"),
                                   "supporting_operation": r.get("supporting_operation")}})
    return {"nodes": nodes, "edges": edges}
