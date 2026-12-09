"""Attack-path and blast-radius analysis (BFS over attacker-traversable edges)."""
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
        if sub.has_edge(u, v):
            if data["status"] == "allow":
                sub[u][v]["status"] = "allow"
            sub[u][v]["types"].append(data["type"])
            sub[u][v]["actions"] += data.get("actions", [])
            sub[u][v]["statements"] += data.get("statements", [])
        else:
            sub.add_edge(u, v, status=data["status"], types=[data["type"]], actions=list(data.get("actions", [])),
                         statements=list(data.get("statements", [])))
    return sub


def _start_label(node: dict) -> str:
    if node.get("type") == "ROLE_SESSION":
        return f"{node['label']} (issued to {node.get('issued_to')})"
    return node.get("label", "")


def analyze(g: nx.MultiDiGraph, start_nodes: list[str], observed_resources: set[str] | None = None,
            now: datetime | None = None) -> dict:
    observed_resources = observed_resources or set()
    sub = attack_subgraph(g)
    reachable: dict[str, str] = {}  # node -> "allow" | "unknown"
    starts_info = []
    active_starts = []
    for s in start_nodes:
        if s not in g:
            starts_info.append({"id": s, "usable": False, "reason": "not present in the twin"})
            continue
        node = g.nodes[s]
        if not node.get("credential_active", True):
            reason = "credential inactive" if node["type"] != "ROLE_SESSION" else "session expired"
            starts_info.append({"id": s, "type": node["type"], "label": _start_label(node), "usable": False, "reason": reason})
            continue
        starts_info.append({"id": s, "type": node["type"], "label": _start_label(node), "usable": True,
                            "reason": "active credential/session"})
        active_starts.append(s)

    # BFS with visited tracking; status degrades to unknown when an unknown edge is crossed.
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
                    hops.append({"from": a, "to": b, "edge_types": sorted(set(e["types"])), "actions": sorted(set(e["actions"])),
                                 "statements": sorted(set(e["statements"]))})
                paths.append({"start": s, "target": target, "nodes": p, "labels": [g.nodes[n]["label"] for n in p],
                              "hops": hops, "status": status,
                              "evidence": "observed" if target in observed_resources else "predicted"})
                count += 1
                if count >= MAX_PATHS_PER_TARGET:
                    break
    paths.sort(key=lambda p: (p["target"], len(p["nodes"]), p["nodes"]))

    return {
        "start_nodes": starts_info,
        "reachable_identities": sorted(set(of_type("IAM_ROLE")) | set(of_type("IAM_USER"))),
        "reachable_s3": of_type("S3_BUCKET"),
        "reachable_dynamodb": of_type("DYNAMODB_TABLE"),
        "reachable_lambda": of_type("LAMBDA_FUNCTION"),
        "reachable_critical": critical_allow,
        "unknown_critical": critical_unknown,
        "critical_evidence": {a: ("observed" if a in observed_resources else "predicted") for a in critical_allow},
        "paths": paths,
        "summary": {
            "critical_reachable": len(critical_allow),
            "unknown_critical": len(critical_unknown),
            "resources_reachable": len([n for n, st in reachable.items() if st == "allow" and g.nodes[n]["type"] in
                                        ("S3_BUCKET", "DYNAMODB_TABLE", "LAMBDA_FUNCTION")]),
            "paths": len(paths),
        },
        "note": "Potential access under the supported threat model; it does not prove every reachable resource was accessed.",
    }


def path_elements(analysis: dict) -> tuple[set[str], set[str]]:
    """Nodes and exact edge IDs (``source|TYPE|target``) on attack paths.

    Edges are identified by id + relationship type, never by (source, target) alone, so parallel non-attack edges
    between the same nodes (RUNS_AS, REQUIRES) are never highlighted by an attack hop.
    """
    nodes, edges = set(), set()
    for p in analysis.get("paths", []):
        nodes.update(p["nodes"])
        for hop in p.get("hops", []):
            for t in hop.get("edge_types", []):
                edges.add(f"{hop['from']}|{t}|{hop['to']}")
    return nodes, edges
