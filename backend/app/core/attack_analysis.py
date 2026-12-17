"""Attack-path and blast-radius analysis over the Firebase Spark security digital twin."""
from __future__ import annotations

from collections import deque
from datetime import datetime

import networkx as nx

from .twin import ATTACK_EDGES

MAX_PATHS_PER_TARGET = 6
MAX_PATH_LENGTH = 5


def attack_subgraph(g: nx.MultiDiGraph) -> nx.DiGraph:
    """Collapse to a simple DiGraph of attacker-traversable edges (allow beats unknown)."""
    sub = nx.DiGraph()
    sub.add_nodes_from(g.nodes(data=True))
    for u, v, data in g.edges(data=True):
        if data.get("type") not in ATTACK_EDGES:
            continue
        if data.get("status") not in ("allow", "unknown"):
            continue
        if sub.has_edge(u, v):
            if data["status"] == "allow":
                sub[u][v]["status"] = "allow"
            sub[u][v]["types"].append(data["type"])
            sub[u][v]["actions"] += data.get("actions", [])
            sub[u][v]["statements"] += data.get("statements", [])
        else:
            sub.add_edge(
                u,
                v,
                status=data["status"],
                types=[data["type"]],
                actions=list(data.get("actions", [])),
                statements=list(data.get("statements", [])),
            )
    return sub


def _start_label(node: dict) -> str:
    if node.get("type") == "AUTH_SESSION":
        return f"{node['label']} (issued to {node.get('issued_to')})"
    return node.get("label", "")


def analyze(
    g: nx.MultiDiGraph,
    start_nodes: list[str],
    observed_resources: set[str] | None = None,
    now: datetime | None = None,
) -> dict:
    _ = now
    observed_resources = observed_resources or set()
    sub = attack_subgraph(g)
    reachable: dict[str, str] = {}
    starts_info = []
    active_starts = []
    for s in start_nodes:
        if s not in g:
            starts_info.append({"id": s, "usable": False, "reason": "not present in the twin"})
            continue
        node = g.nodes[s]
        if not node.get("credential_active", True):
            st = node.get("status")
            if st == "disabled":
                reason = "Firebase user disabled"
            elif st == "contained":
                reason = "Firebase session blocked by session_controls"
            elif node["type"] == "AUTH_SESSION":
                reason = "Firebase ID token expired"
            else:
                reason = "identity or session restricted"
            starts_info.append({"id": s, "type": node["type"], "label": _start_label(node), "usable": False, "reason": reason})
            continue
        starts_info.append(
            {
                "id": s,
                "type": node["type"],
                "label": _start_label(node),
                "usable": True,
                "reason": "active Firebase user or retained ID token",
            }
        )
        active_starts.append(s)

    queue = deque((s, "allow") for s in active_starts)
    best: dict[str, str] = {s: "allow" for s in active_starts}
    while queue:
        node, status = queue.popleft()
        for nxt in sub.successors(node):
            edge_status = "allow" if status == "allow" and sub[node][nxt]["status"] == "allow" else "unknown"
            prev = best.get(nxt)
            if prev == "allow" or (prev == "unknown" and edge_status == "unknown"):
                continue
            best[nxt] = edge_status
            queue.append((nxt, edge_status))
    for n, st in best.items():
        if n not in active_starts:
            reachable[n] = st

    def of_type(t: str) -> list[str]:
        return sorted(n for n, st in reachable.items() if st == "allow" and g.nodes[n]["type"] == t)

    critical_allow = sorted(n for n, st in reachable.items() if st == "allow" and g.nodes[n].get("critical"))
    critical_unknown = sorted(n for n, st in reachable.items() if st == "unknown" and g.nodes[n].get("critical"))

    paths = []
    for target in critical_allow + critical_unknown:
        for s in active_starts:
            count = 0
            for p in nx.all_simple_paths(sub, s, target, cutoff=MAX_PATH_LENGTH):
                hops = []
                status = "allow"
                for a, b in zip(p, p[1:]):
                    e = sub[a][b]
                    if e["status"] != "allow":
                        status = "unknown"
                    hops.append(
                        {
                            "from": a,
                            "to": b,
                            "edge_types": sorted(set(e["types"])),
                            "actions": sorted(set(e["actions"])),
                            "statements": sorted(set(e["statements"])),
                        }
                    )
                paths.append(
                    {
                        "start": s,
                        "target": target,
                        "nodes": p,
                        "labels": [g.nodes[n]["label"] for n in p],
                        "hops": hops,
                        "status": status,
                        "evidence": "observed" if target in observed_resources else "predicted",
                    }
                )
                count += 1
                if count >= MAX_PATHS_PER_TARGET:
                    break

    collections_reachable = of_type("FIRESTORE_COLLECTION")
    services_reachable = of_type("LOCAL_DOCUMENT_SERVICE")
    return {
        "start_nodes": starts_info,
        "reachable_resources": sorted(
            n for n in reachable if g.nodes[n]["type"] in ("FIRESTORE_COLLECTION", "LOCAL_DOCUMENT_SERVICE")
        ),
        "reachable_collections": collections_reachable,
        "reachable_buckets": collections_reachable,  # backward-compatible UI key if any component checks count
        "reachable_databases": collections_reachable,
        "reachable_services": services_reachable,
        "reachable_identities": of_type("FIREBASE_USER"),
        "reachable_critical": critical_allow,
        "unknown_critical": critical_unknown,
        "critical_evidence": {n: "observed" if n in observed_resources else "predicted" for n in critical_allow},
        "blast_radius_count": len(critical_allow),
        "paths": paths,
        "summary": {
            "resources_reachable": len(collections_reachable) + len(services_reachable),
            "paths": len(paths),
        },
    }


def path_elements(analysis: dict) -> tuple[set[str], set[str]]:
    nodes: set[str] = set()
    edges: set[str] = set()
    for p in analysis.get("paths", []):
        nodes.update(p["nodes"])
        for h in p["hops"]:
            for t in h["edge_types"]:
                edges.add(f"{h['from']}|{t}|{h['to']}")
    return nodes, edges
