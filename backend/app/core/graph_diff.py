"""Deterministic comparison of two Cytoscape-format snapshots (by stable element id), with change semantics.

A missing relationship is only classified BLOCKED when a planned containment operation (explicit deny, session restriction,
disabled credential) supports it; policy restoration is REMOVED; other disappearances are PERMISSION_CHANGED, SESSION_EXPIRED,
RESOURCE_UNAVAILABLE or UNKNOWN (e.g. incomplete discovery) - never silently reported as successful containment.
"""
from __future__ import annotations

from fnmatch import fnmatchcase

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
    out = []
    for o in ops:
        if o.get("op") == "put_resource_policy":
            if o.get("target") == edge["target"]:
                out.append(o)
        elif o.get("op") == "put_trust_policy":
            if edge.get("type") == "CAN_ASSUME" and o.get("target") == edge["target"]:
                out.append(o)
        elif o.get("target") in principals:
            out.append(o)
    return out


def _as_list(v):
    return v if isinstance(v, list) else [v] if v is not None else []


def _deny_applies(op: dict, edge: dict, nodes_before: dict) -> tuple[bool, str | None]:
    """Does this deny policy actually cover the relationship's action and resource (and supported condition context)?
    Returns (applies, cause) where cause is explicit_deny | session_restriction."""
    src = nodes_before.get(edge["source"]) or {}
    target = nodes_before.get(edge["target"]) or {}
    actions = [a.lower() for a in (edge.get("actions") or [])]
    resources = list(edge.get("resources") or []) + ([target["arn"]] if target.get("arn") else [])
    for st in _as_list((op.get("document") or {}).get("Statement")):
        if st.get("Effect") != "Deny":
            continue
        pats = [a.lower() for a in _as_list(st.get("Action"))]
        if actions and not any(fnmatchcase(a, pat) for a in actions for pat in pats):
            continue
        rpats = _as_list(st.get("Resource")) or ["*"]
        if resources and not any(fnmatchcase(r, rp) or fnmatchcase(r, rp.rstrip("*") + "*") for r in resources for rp in rpats):
            continue
        cond = st.get("Condition") or {}
        if not cond:
            return True, "explicit_deny"
        keys = {k.lower() for block in cond.values() if isinstance(block, dict) for k in block}
        if keys == {"aws:tokenissuetime"}:
            if src.get("type") == "ROLE_SESSION":
                return True, "session_restriction"
            continue  # a token-issue-time deny does not apply to the role itself
        continue  # unsupported condition: do not claim containment
    return False, None


def _traversable(edge: dict | None, nodes: dict) -> bool:
    if not edge or edge.get("tombstone") or edge.get("type") not in ATTACK_TYPES or edge.get("status") != "allow":
        return False
    src = nodes.get(edge["source"]) or {}
    return src.get("credential_active", True) is not False


def _classify_removed(edge: dict, nb: dict, na: dict, ops: list[dict], discovery_complete: bool) -> tuple[str, str, dict | None]:
    # Incomplete discovery is considered FIRST: a missing element may simply not have been discovered.
    if not discovery_complete:
        return "UNKNOWN", "discovery of the later snapshot was incomplete; absence is not evidence of containment", None
    if edge["source"] not in na or edge["target"] not in na:
        return "RESOURCE_UNAVAILABLE", "confirmed absent from a complete later snapshot", None
    if (na.get(edge["source"]) or {}).get("status") == "expired":
        return "SESSION_EXPIRED", "the role session expired", None
    for op in _ops_for(edge, nb, ops):
        name = op.get("policy_name") or ""
        if _is_deny(op):
            applies, cause = _deny_applies(op, edge, nb)
            if not applies:
                continue  # unrelated deny: does not explain this relationship
            if cause == "session_restriction":
                return "BLOCKED", "session restriction (revoke-older-sessions explicit deny)", op
            return "BLOCKED", f"explicit deny covering {', '.join(edge.get('actions') or ['the action'])}", op
        if op.get("op") == "delete_inline_policy":
            return "REMOVED", f"policy restoration: removed non-approved policy {name}", op
        if op.get("op") == "put_inline_policy":
            return "REMOVED", f"policy restoration: approved policy {name} no longer grants it", op
        if op.get("op") == "put_trust_policy":
            return "REMOVED", "trust policy restored to the approved baseline", op
        if op.get("op") == "put_resource_policy":
            return "REMOVED", "resource policy restored to the approved baseline", op
    return "PERMISSION_CHANGED", "no longer authorized; not attributable to a planned operation", None


def _exposure_state(nid: str, nodes: dict, analysis: dict | None, discovery_complete: bool) -> str:
    """REACHABLE | NOT_REACHABLE | UNKNOWN, from attack-analysis results and discovery quality (not just flags)."""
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


TRANSITION = {("REACHABLE", "REACHABLE"): "still_exposed", ("REACHABLE", "NOT_REACHABLE"): "no_longer_reachable",
              ("NOT_REACHABLE", "REACHABLE"): "newly_exposed", ("UNKNOWN", "REACHABLE"): "newly_exposed",
              ("UNKNOWN", "NOT_REACHABLE"): "no_longer_reachable"}


def graph_diff(before: dict | None, after: dict | None, ops: list[dict] | None = None, discovery_complete: bool = True,
               evidence_quality: str = "modelled", before_analysis: dict | None = None, after_analysis: dict | None = None,
               guardrail_visibility: str = "complete", authorization_uncertainty: list[str] | None = None) -> dict:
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
        critical = b.get("critical") or a.get("critical") or b.get("exposed") or a.get("exposed")
        if not critical:
            exposure, sb, sa = None, None, None
        else:
            sb = _exposure_state(nid, bn, before_analysis, True)
            sa = "UNKNOWN" if (nid not in an and not discovery_complete) else _exposure_state(nid, an, after_analysis, discovery_complete)
            exposure = "unknown" if sa == "UNKNOWN" else TRANSITION.get((sb, sa), "unchanged")
        node_changes.append({"id": nid, "type": (a or b).get("type"), "exposure": exposure, "exposure_before": sb, "exposure_after": sa,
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
        "exposure": {"before": sorted(n["id"] for n in node_changes if n["exposure_before"] == "REACHABLE"),
                     "after": sorted(n["id"] for n in node_changes if n["exposure_after"] == "REACHABLE"),
                     "unknown_after": sorted(n["id"] for n in node_changes if n["exposure_after"] == "UNKNOWN")},
        "discovery_complete": discovery_complete, "evidence_quality": evidence_quality,
        # Topology completeness and authorization certainty are separate: unreadable organization SCPs leave the graph
        # complete but mean a REACHABLE claim may be blocked by a guardrail AegisTwin cannot see (never the reverse).
        "guardrail_visibility": guardrail_visibility,
        "authorization_uncertainty": list(authorization_uncertainty or [])[:10],
        "guardrail_note": None if guardrail_visibility in ("complete", "not_in_organization") else
        "Organization SCPs are not fully visible: reachable exposures are upper bounds; removals by AegisTwin's own deny "
        "or restore operations are unaffected.",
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
    exposure = {n["id"]: n.get("exposure_after") for n in diff.get("node_changes", []) if n.get("exposure_after")}
    nodes = [{"data": {**n["data"], "diff": "added" if n["data"]["id"] in added_n else
                       "changed" if n["data"]["id"] in changed_n else "unchanged",
                       **({"exposure_state": exposure[n["data"]["id"]]} if n["data"]["id"] in exposure else {})}}
             for n in (after or {}).get("nodes", [])]
    present = {n["data"]["id"] for n in nodes}
    for nid in diff["removed_nodes"]:
        nodes.append({"data": {**bn[nid], "diff": "removed", "tombstone": True, "exposed": False, "compromised": False, "on_path": False}})
        present.add(nid)
    edges = []
    for e in (after or {}).get("edges", []):
        eid = e["data"]["id"]
        r = reasons.get(eid)
        edges.append({"data": {**e["data"], "diff": "added" if eid in added_e else "changed" if eid in changed_e else "unchanged",
                               **({"change_type": r["change_type"], "change_reason": r["change_reason"], "traversable": r["traversable_after"],
                                   "evidence_quality": r["evidence_quality"]} if r else {})}})
    for eid in diff["removed_edges"]:
        d = be[eid]
        r = reasons.get(eid) or {}
        if d["source"] in present and d["target"] in present:
            edges.append({"data": {**d, "diff": "removed", "tombstone": True, "traversable": False, "on_path": False,
                                   "change_type": r.get("change_type", "REMOVED"), "change_reason": r.get("change_reason"),
                                   "supporting_operation": r.get("supporting_operation"), "evidence_quality": r.get("evidence_quality")}})
    return {"nodes": nodes, "edges": edges}
