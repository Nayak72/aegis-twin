"""Deterministic graph comparison of two Cytoscape-format snapshots (by stable element id)."""
from __future__ import annotations

COMPARED_NODE_FIELDS = ("status", "credential_active", "exposed", "compromised", "on_path")
COMPARED_EDGE_FIELDS = ("status", "actions", "on_path")


def _index(graph: dict | None, group: str) -> dict[str, dict]:
    return {e["data"]["id"]: e["data"] for e in (graph or {}).get(group, [])}


def graph_diff(before: dict | None, after: dict | None) -> dict:
    bn, an = _index(before, "nodes"), _index(after, "nodes")
    be, ae = _index(before, "edges"), _index(after, "edges")
    changed_nodes = sorted(n for n in bn.keys() & an.keys() if any(bn[n].get(f) != an[n].get(f) for f in COMPARED_NODE_FIELDS))
    changed_edges = sorted(e for e in be.keys() & ae.keys() if any(be[e].get(f) != ae[e].get(f) for f in COMPARED_EDGE_FIELDS))
    removed_edges = sorted(be.keys() - ae.keys())
    added_edges = sorted(ae.keys() - be.keys())
    removed_attack = [e for e in removed_edges if be[e].get("attack_edge")]
    return {
        "added_nodes": sorted(an.keys() - bn.keys()), "removed_nodes": sorted(bn.keys() - an.keys()), "changed_nodes": changed_nodes,
        "added_edges": added_edges, "removed_edges": removed_edges, "changed_edges": changed_edges,
        "removed_attack_edges": removed_attack,
        "counts": {"nodes_before": len(bn), "nodes_after": len(an), "edges_before": len(be), "edges_after": len(ae),
                   "added_edges": len(added_edges), "removed_edges": len(removed_edges), "changed_edges": len(changed_edges),
                   "added_nodes": len(an.keys() - bn.keys()), "removed_nodes": len(bn.keys() - an.keys()),
                   "changed_nodes": len(changed_nodes)},
    }


def diff_overlay(before: dict | None, after: dict | None, diff: dict | None = None) -> dict:
    """The after-graph annotated for display: added/changed marked, removed edges kept as non-traversable tombstones."""
    diff = diff or graph_diff(before, after)
    be = _index(before, "edges")
    bn = _index(before, "nodes")
    added_e, changed_e = set(diff["added_edges"]), set(diff["changed_edges"])
    added_n, changed_n = set(diff["added_nodes"]), set(diff["changed_nodes"])
    nodes = [{"data": {**n["data"], "diff": "added" if n["data"]["id"] in added_n else
                       "changed" if n["data"]["id"] in changed_n else "unchanged"}} for n in (after or {}).get("nodes", [])]
    present = {n["data"]["id"] for n in nodes}
    for nid in diff["removed_nodes"]:
        nodes.append({"data": {**bn[nid], "diff": "removed", "tombstone": True}})
        present.add(nid)
    edges = [{"data": {**e["data"], "diff": "added" if e["data"]["id"] in added_e else
                       "changed" if e["data"]["id"] in changed_e else "unchanged"}} for e in (after or {}).get("edges", [])]
    for eid in diff["removed_edges"]:
        d = be[eid]
        if d["source"] in present and d["target"] in present:
            edges.append({"data": {**d, "diff": "removed", "tombstone": True, "traversable": False, "on_path": False}})
    return {"nodes": nodes, "edges": edges}
