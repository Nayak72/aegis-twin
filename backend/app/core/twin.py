"""Security digital twin: NetworkX graph of identities, permissions and resources."""
from __future__ import annotations

from datetime import datetime

import networkx as nx

from ..schemas import Environment, RoleSession
from .permissions import ALLOW, UNKNOWN, Principal, authorize_any, principal_for, trust_allows

ATTACK_EDGES = {"CAN_ASSUME", "CAN_READ", "CAN_INVOKE", "EXPOSES_DATA"}
RESOURCE_ACCESS = {
    "S3_BUCKET": ("CAN_READ", ["s3:GetObject"]),
    "DYNAMODB_TABLE": ("CAN_READ", ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan"]),
    "LAMBDA_FUNCTION": ("CAN_INVOKE", ["lambda:InvokeFunction"]),
}


def session_node_id(session: RoleSession) -> str:
    return f"session:{session.id}"


def resource_label(res) -> str:
    return f"{'bucket' if res.type == 'S3_BUCKET' else 'resource'}-policy:{res.id}"


def _principal_edges(g: nx.MultiDiGraph, env: Environment, source: str, principal: Principal) -> None:
    for res in env.resources:
        edge_type, actions = RESOURCE_ACCESS[res.type]
        allowed_actions, refs, arns, unknown = [], [], set(), False
        for action in actions:
            result, r, allowed_arns = authorize_any(principal, action, res.probe_arns(), res.resource_policy,
                                                    resource_label(res), env.account_id, res.tags)
            if result == ALLOW:
                allowed_actions.append(action)
                refs += r
                arns.update(allowed_arns)
            elif result == UNKNOWN:
                unknown = True
                refs += r
        if allowed_actions or unknown:
            g.add_edge(source, res.id, key=edge_type, type=edge_type,
                       status="allow" if allowed_actions else "unknown",
                       actions=allowed_actions, resources=sorted(arns), statements=sorted(set(refs)))
    for role in env.identities:
        if role.type != "IAM_ROLE" or role.id == source:
            continue
        result, refs, _ = authorize_any(principal, "sts:AssumeRole", [role.arn], account_id=env.account_id,
                                        resource_tags=role.tags)
        if result not in (ALLOW, UNKNOWN):
            continue
        trust = trust_allows(role, principal.arn, env.account_id, principal.context)
        if trust not in (ALLOW, UNKNOWN):
            continue
        status = "allow" if result == ALLOW and trust == ALLOW else "unknown"
        g.add_edge(source, role.id, key="CAN_ASSUME", type="CAN_ASSUME", status=status, actions=["sts:AssumeRole"],
                   resources=[role.arn], statements=sorted(set(refs)), trust=trust)


def build_graph(env: Environment, sessions: list[RoleSession] | None = None, now: datetime | None = None) -> nx.MultiDiGraph:
    g = nx.MultiDiGraph()
    for ident in env.identities:
        g.add_node(ident.id, label=ident.name, type=ident.type, arn=ident.arn, criticality=0, critical=False,
                   protected=ident.protected, credential_active=ident.credential_active,
                   status="active" if ident.credential_active else "credential_inactive",
                   policies=[p.name for p in ident.policies],
                   access_keys=[{"id": k.access_key_id[:4] + "…" + k.access_key_id[-4:], "status": k.status} for k in ident.access_keys])
    for res in env.resources:
        g.add_node(res.id, label=res.name, type=res.type, arn=res.arn, criticality=res.criticality, critical=res.critical,
                   protected=res.protected, monitoring=res.monitoring, status="active", object_count=len(res.objects))
    for svc in env.services:
        g.add_node(svc.id, label=svc.name, type="APPLICATION_SERVICE", arn=None, criticality=svc.criticality, critical=False,
                   protected=False, status="running" if env.services_running else "stopped")

    for ident in env.identities:
        _principal_edges(g, env, ident.id, principal_for(ident, env=env))

    for sess in sessions or []:
        role = env.identity(sess.role_id)
        if role is None:
            continue
        nid = session_node_id(sess)
        active = sess.active_at(now) if now else True
        g.add_node(nid, label=f"{role.name} session", type="ROLE_SESSION", arn=None, criticality=0, critical=False,
                   protected=False, credential_active=active, status="active" if active else "expired",
                   issued_to=sess.issued_to, issued_at=sess.issued_at.isoformat(), role=sess.role_id)
        g.add_edge(nid, sess.role_id, key="RUNS_AS", type="RUNS_AS", status="allow", actions=[], resources=[], statements=[])
        _principal_edges(g, env, nid, principal_for(role, {"token_issue_time": sess.issued_at}, env=env, session=sess))

    for res in env.resources:
        if res.type != "LAMBDA_FUNCTION" or not res.execution_role:
            continue
        role = env.identity(res.execution_role)
        g.add_edge(res.id, res.execution_role, key="RUNS_AS", type="RUNS_AS", status="allow", actions=[], resources=[], statements=[])
        for exposure in res.returns_data_from:
            target = env.resource(exposure["resource"])
            if role is None or target is None:
                continue
            result, refs, arns = authorize_any(principal_for(role, env=env), exposure["action"],
                                               target.probe_arns(exposure.get("object_prefix")), target.resource_policy,
                                               resource_label(target), env.account_id, target.tags)
            if result in (ALLOW, UNKNOWN):
                g.add_edge(res.id, target.id, key="EXPOSES_DATA", type="EXPOSES_DATA",
                           status="allow" if result == ALLOW else "unknown", actions=[exposure["action"]],
                           resources=sorted(arns), statements=refs, via_role=role.id)

    for svc in env.services:
        g.add_edge(svc.id, svc.identity, key="RUNS_AS", type="RUNS_AS", status="allow", actions=[], resources=[], statements=[])
        for req in svc.requirements:
            g.add_edge(svc.id, req.resource, key=f"REQUIRES:{req.id}", type="REQUIRES", status="allow",
                       actions=[req.action], resources=[], statements=[], requirement=req.id, principal=req.principal)
    return g


def to_cytoscape(g: nx.MultiDiGraph, highlight_nodes: set[str] | None = None, highlight_edges: set[tuple] | None = None,
                 exposed: set[str] | None = None, compromised: set[str] | None = None) -> dict:
    highlight_nodes = highlight_nodes or set()
    highlight_edges = highlight_edges or set()
    exposed = exposed or set()
    compromised = compromised or set()
    nodes = []
    for nid in sorted(g.nodes):
        data = {k: v for k, v in g.nodes[nid].items()}
        data.update(id=nid, on_path=nid in highlight_nodes, exposed=nid in exposed, compromised=nid in compromised)
        nodes.append({"data": data})
    edges = []
    for u, v, k, data in sorted(g.edges(keys=True, data=True), key=lambda e: (e[0], e[1], e[2])):
        d = dict(data)
        d.update(id=f"{u}|{k}|{v}", source=u, target=v, attack_edge=d.get("type") in ATTACK_EDGES,
                 on_path=(u, v) in highlight_edges)
        edges.append({"data": d})
    return {"nodes": nodes, "edges": edges}
