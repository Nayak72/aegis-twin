"""Security digital twin: NetworkX graph of identities, permissions and resources."""
from __future__ import annotations

from datetime import datetime

import networkx as nx

from ..schemas import Environment, RoleSession
from .permissions import (ALLOW, UNKNOWN, Principal, _condition_state, as_list, authorize_any, evaluate_resource_policy,
                          principal_for, trust_allows)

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
    from .dependencies import evaluate_services

    svc_eval = {s["id"]: s for s in evaluate_services(env)}
    for svc in env.services:
        ev = svc_eval.get(svc.id, {})
        g.add_node(svc.id, label=svc.name, type="APPLICATION_SERVICE", arn=None, criticality=svc.criticality, critical=False,
                   protected=False, status=ev.get("operational_status", "unknown"), status_reason=ev.get("reason"))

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

    _external_entry_points(g, env)

    for svc in env.services:
        g.add_edge(svc.id, svc.identity, key="RUNS_AS", type="RUNS_AS", status="allow", actions=[], resources=[], statements=[])
        for req in svc.requirements:
            g.add_edge(svc.id, req.resource, key=f"REQUIRES:{req.id}", type="REQUIRES", status="allow",
                       actions=[req.action], resources=[], statements=[], requirement=req.id, principal=req.principal)
    return g


def edge_id(u: str, key: str, v: str) -> str:
    return f"{u}|{key}|{v}"


def to_cytoscape(g: nx.MultiDiGraph, highlight_nodes: set[str] | None = None, highlight_edges: set[str] | None = None,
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
        eid = edge_id(u, k, v)
        attack = d.get("type") in ATTACK_EDGES
        d.update(id=eid, source=u, target=v, attack_edge=attack, on_path=attack and eid in highlight_edges)
        edges.append({"data": d})
    return {"nodes": nodes, "edges": edges}


# ------------------------------------------------------------------------------------------------ external exposure
PUBLIC = "external:public"


def _external_principals(principal_element, account_id: str) -> list[str]:
    """External principals named by a policy Principal element: other-account ARNs/IDs, or '*' (anyone)."""
    if principal_element == "*":
        return ["*"]
    if not isinstance(principal_element, dict):
        return []
    out = []
    for p in as_list(principal_element.get("AWS")):
        p = str(p)
        if p == "*":
            out.append("*")
        elif p.isdigit() and p != account_id:
            out.append(f"arn:aws:iam::{p}:root")
        elif p.startswith("arn:") and p.split(":")[4] != account_id:
            out.append(p)
    return out


def _external_node(g, ext: str) -> str:
    if ext == "*":
        nid, label = PUBLIC, "Anyone (public)"
    else:
        acct = ext.split(":")[4]
        nid, label = f"external:{acct}", f"External account {acct}"
    if nid not in g:
        g.add_node(nid, label=label, type="EXTERNAL_PRINCIPAL", arn=None if ext == "*" else f"arn:aws:iam::{ext.split(':')[4]}:root",
                   criticality=0, critical=False, protected=False, credential_active=True, status="external",
                   principals=[])
    if ext not in g.nodes[nid]["principals"]:
        g.nodes[nid]["principals"].append(ext)
    return nid


def _external_entry_points(g: nx.MultiDiGraph, env: Environment) -> None:
    """Cross-account and public grants become EXTERNAL_PRINCIPAL entry points.

    The external side is attacker-controlled (its own policies can always allow), so only this account's trust and
    resource policies decide - which AegisTwin can evaluate. Explicit Deny statements in the same policy still apply.
    """
    for role in env.identities:
        if role.type != "IAM_ROLE" or not role.trust_policy:
            continue
        for idx, stmt in enumerate(as_list(role.trust_policy.get("Statement"))):
            if stmt.get("Effect") != "Allow" or "sts:assumerole" not in [a.lower() for a in as_list(stmt.get("Action"))]:
                continue
            for ext in _external_principals(stmt.get("Principal"), env.account_id):
                cond = _condition_state(stmt.get("Condition") or {}, {"account_id": env.account_id})
                if cond == "false":
                    continue
                nid = _external_node(g, ext)
                g.add_edge(nid, role.id, key="CAN_ASSUME", type="CAN_ASSUME", status="allow" if cond == "true" else "unknown",
                           actions=["sts:AssumeRole"], resources=[role.arn], external=True,
                           statements=[f"trust-policy:{role.id}#{stmt.get('Sid') or idx}"])
    for res in env.resources:
        if not res.resource_policy:
            continue
        edge_type, actions = RESOURCE_ACCESS[res.type]
        externals = {ext for st in as_list(res.resource_policy.get("Statement")) if st.get("Effect") == "Allow"
                     for ext in _external_principals(st.get("Principal"), env.account_id)}
        for ext in sorted(externals):
            principal = Principal(arn="*" if ext == "*" else ext, policies=[], kind="external",
                                  context={"account_id": ext.split(":")[4] if ext != "*" else "", "secure_transport": True})
            allowed, unknown, refs, arns = [], False, [], set()
            for action in actions:
                for arn in res.probe_arns():
                    d = evaluate_resource_policy(res.resource_policy, resource_label(res), principal, env.account_id, action, arn)
                    if d.result == ALLOW:
                        allowed.append(action)
                        arns.add(arn)
                        refs += [r.replace("session::", "") for r in d.allow_refs]
                    elif d.result == UNKNOWN:
                        unknown = True
                        refs += d.unknown_refs
            if allowed or unknown:
                nid = _external_node(g, ext)
                g.add_edge(nid, res.id, key=edge_type, type=edge_type, status="allow" if allowed else "unknown",
                           actions=sorted(set(allowed)), resources=sorted(arns), statements=sorted(set(refs)), external=True)


def external_exposure(g: nx.MultiDiGraph) -> dict:
    """Critical assets reachable from outside the account (other accounts or the public)."""
    from .attack_analysis import analyze

    starts = sorted(n for n, d in g.nodes(data=True) if d.get("type") == "EXTERNAL_PRINCIPAL")
    if not starts:
        return {"entry_points": [], "reachable_critical": [], "unknown_critical": [], "paths": []}
    result = analyze(g, starts)
    return {"entry_points": [{"id": s, "label": g.nodes[s]["label"], "principals": g.nodes[s]["principals"]} for s in starts],
            "reachable_critical": result["reachable_critical"], "unknown_critical": result["unknown_critical"],
            "paths": [p["labels"] for p in result["paths"]]}
