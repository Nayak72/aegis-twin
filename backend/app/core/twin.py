"""Firebase Spark Security Digital Twin: NetworkX graph of Firebase project, Auth users, roles, entitlements, sessions, collections, and local Document Service."""
from __future__ import annotations

from datetime import datetime

import networkx as nx

from ..schemas import AuthSession, Environment
from .permissions import ALLOW, UNKNOWN, authorize, authorize_any

ATTACK_EDGES = {"CAN_IMPERSONATE", "HAS_SESSION", "CAN_READ", "CAN_WRITE", "CAN_INVOKE", "EXPOSES_DATA"}
RESOURCE_ACCESS = {
    "FIRESTORE_COLLECTION": [
        ("CAN_READ", "firestore.documents.get"),
        ("CAN_WRITE", "firestore.documents.update"),
    ],
    "LOCAL_DOCUMENT_SERVICE": [
        ("CAN_INVOKE", "document_service.invoke"),
    ],
}
PUBLIC = "external:public"


def session_node_id(session: AuthSession) -> str:
    return f"session:{session.id}"


def _principal_edges(
    g: nx.MultiDiGraph,
    env: Environment,
    source_node_id: str,
    principal_id: str,
    *,
    now: datetime | None = None,
    session: AuthSession | None = None,
) -> None:
    for res in env.resources:
        for edge_type, perm in RESOURCE_ACCESS.get(res.type, []):
            objs = res.document_ids[:5] if res.type == "FIRESTORE_COLLECTION" else None
            dec = authorize_any(env, principal_id, perm, res.id, object_names=objs, now=now, session=session)
            if dec.decision == ALLOW:
                g.add_edge(
                    source_node_id,
                    res.id,
                    key=edge_type,
                    type=edge_type,
                    status="allow",
                    actions=[perm],
                    resources=[res.resource_name],
                    statements=sorted(set(dec.matched_bindings)),
                )
            elif dec.decision == UNKNOWN:
                g.add_edge(
                    source_node_id,
                    res.id,
                    key="UNKNOWN_ACCESS",
                    type="UNKNOWN_ACCESS",
                    status="unknown",
                    actions=[perm],
                    resources=[res.resource_name],
                    statements=sorted(set(dec.uncertainty_reasons)),
                )

    if source_node_id == principal_id:
        for target_ident in env.identities:
            if target_ident.id == source_node_id:
                continue
            d_role = authorize(
                env,
                principal_id,
                "firebase.auth.assumeElevatedRole",
                target_identity_id=target_ident.id,
                now=now,
            )
            if d_role.decision in (ALLOW, UNKNOWN):
                g.add_edge(
                    source_node_id,
                    target_ident.id,
                    key="CAN_IMPERSONATE",
                    type="CAN_IMPERSONATE",
                    status="allow" if d_role.decision == ALLOW else "unknown",
                    actions=["firebase.auth.assumeElevatedRole"],
                    resources=[target_ident.resource_name],
                    statements=sorted(set(d_role.matched_bindings or d_role.uncertainty_reasons)),
                )


def build_graph(
    env: Environment,
    sessions: list[AuthSession] | None = None,
    now: datetime | None = None,
) -> nx.MultiDiGraph:
    g = nx.MultiDiGraph()
    proj_node = f"project:{env.project_id}"
    g.add_node(
        proj_node,
        label=env.project_id,
        type="FIREBASE_PROJECT",
        resource_name=f"projects/{env.project_id}",
        criticality=0,
        critical=False,
        protected=True,
        status="active",
        plan=env.plan,
    )

    seen_roles: set[str] = set()
    for ident in env.identities:
        role_list = [r for r in (ident.custom_claims.get("role"), ident.custom_claims.get("elevated_role")) if r]
        policies = [f"claims.role={r}" for r in role_list] + [f"collection:{c}" for c in ident.allowed_collections]
        if ident.document_service_invoke:
            policies.append("document_service:invoke")
        g.add_node(
            ident.id,
            label=ident.name,
            type="FIREBASE_USER",
            email=ident.email,
            uid=ident.uid,
            resource_name=ident.resource_name,
            criticality=0,
            critical=False,
            protected=ident.protected,
            credential_active=ident.credential_active,
            disabled=ident.disabled,
            status="active" if ident.credential_active else "disabled",
            policies=sorted(set(policies)),
        )
        g.add_edge(proj_node, ident.id, key="CONTAINS", type="CONTAINS", status="allow", actions=[], resources=[], statements=[])

        for role_name in role_list:
            rnid = f"role:{role_name}"
            if rnid not in seen_roles:
                seen_roles.add(rnid)
                g.add_node(rnid, label=role_name, type="ROLE", criticality=0, critical=False, status="active")
            g.add_edge(ident.id, rnid, key="HAS_ROLE", type="HAS_ROLE", status="allow", actions=[], resources=[], statements=[])

        ent_nid = f"entitlement:{ident.id}"
        ent_summary = ", ".join(ident.allowed_collections or (["document_service:invoke"] if ident.document_service_invoke else ["none"]))
        g.add_node(
            ent_nid,
            label=f"Entitlements ({ent_summary})",
            type="ENTITLEMENT",
            criticality=0,
            critical=False,
            status="active" if not ident.disabled else "disabled",
            allowed_collections=list(ident.allowed_collections),
            document_service_invoke=ident.document_service_invoke,
        )
        g.add_edge(ident.id, ent_nid, key="HAS_ENTITLEMENT", type="HAS_ENTITLEMENT", status="allow", actions=[], resources=[], statements=[])

    for res in env.resources:
        g.add_node(
            res.id,
            label=res.name,
            type=res.type,
            resource_name=res.resource_name,
            collection_name=res.collection_name,
            criticality=res.criticality,
            critical=res.critical,
            protected=res.protected,
            monitoring=res.monitoring,
            status="active",
            document_count=len(res.document_ids),
        )
        g.add_edge(proj_node, res.id, key="CONTAINS", type="CONTAINS", status="allow", actions=[], resources=[], statements=[])
        if res.type == "FIRESTORE_COLLECTION":
            for doc_id in res.document_ids[:3]:
                dnid = f"doc:{res.collection_name}/{doc_id}"
                g.add_node(
                    dnid,
                    label=doc_id,
                    type="FIRESTORE_DOCUMENT",
                    collection=res.collection_name,
                    criticality=0,
                    critical=False,
                    status="active",
                )
                g.add_edge(res.id, dnid, key="CONTAINS", type="CONTAINS", status="allow", actions=[], resources=[], statements=[])

    from .dependencies import evaluate_services

    svc_eval = {s["id"]: s for s in evaluate_services(env)}
    for svc in env.services:
        ev = svc_eval.get(svc.id, {})
        svc_nid = f"svc:{svc.id}"
        g.add_node(
            svc_nid,
            service_id=svc.id,
            label=svc.name,
            type="BUSINESS_SERVICE",
            resource_name=None,
            criticality=svc.criticality,
            critical=False,
            protected=False,
            status=ev.get("operational_status", "unknown"),
            status_reason=ev.get("reason"),
        )
        g.add_edge(svc_nid, svc.identity, key="DEPENDS_ON", type="DEPENDS_ON", status="allow", actions=[], resources=[], statements=[])
        for req in svc.requirements:
            g.add_edge(
                svc_nid,
                req.resource,
                key=f"REQUIRES:{req.id}",
                type="REQUIRES",
                status="allow",
                actions=[req.permission],
                resources=[],
                statements=[],
                requirement=req.id,
                principal=req.principal,
            )

    for ident in env.identities:
        _principal_edges(g, env, ident.id, ident.id, now=now)

    # Retained Firebase ID token sessions (captures stale elevated_role claims until restricted or expired)
    for sess in sessions or []:
        src_ident = env.identity(sess.identity_id)
        if src_ident is None:
            continue
        nid = session_node_id(sess)
        unexpired = sess.active_at(now) if now else (sess.status == "ACTIVE")
        has_elevated = bool((sess.claims_snapshot or {}).get("elevated_role"))
        blocked_by_ctrl = (
            src_ident.disabled
            or (has_elevated and src_ident.block_elevated_claims)
            or (src_ident.session_min_auth_time > 0 and sess.auth_time < src_ident.session_min_auth_time)
        )
        effective_active = unexpired and not blocked_by_ctrl
        status_label = (
            "active"
            if effective_active
            else ("disabled" if src_ident.disabled else ("contained" if blocked_by_ctrl else "expired"))
        )
        role_desc = sess.target_role or str((sess.claims_snapshot or {}).get("role") or "session")
        g.add_node(
            nid,
            label=f"ID Token ({src_ident.id} as {role_desc})",
            type="AUTH_SESSION",
            resource_name=src_ident.resource_name,
            criticality=0,
            critical=False,
            protected=False,
            credential_active=effective_active,
            status=status_label,
            issued_to=sess.identity_id,
            issued_at=sess.issued_at.isoformat(),
            expires_at=sess.expires_at.isoformat() if sess.expires_at else None,
            target_service_account=sess.target_role or sess.identity_id,
            role=role_desc,
        )
        g.add_edge(
            sess.identity_id,
            nid,
            key="HAS_SESSION",
            type="HAS_SESSION",
            status="allow" if effective_active else "blocked",
            actions=["firebase.auth.useRetainedToken"],
            resources=[],
            statements=[f"auth_time={sess.auth_time}"],
        )
        if effective_active:
            _principal_edges(g, env, nid, src_ident.id, now=now, session=sess)

    # Local Document Service runtime identity + Firestore data exposure contract
    for res in env.resources:
        if res.type != "LOCAL_DOCUMENT_SERVICE" or not res.runtime_identity:
            continue
        runtime_ident = env.identity(res.runtime_identity)
        g.add_edge(res.id, res.runtime_identity, key="RUNS_AS", type="RUNS_AS", status="allow", actions=[], resources=[], statements=[])
        for exposure in res.returns_data_from:
            target = env.resource(exposure["resource"])
            if runtime_ident is None or target is None:
                continue
            objs = target.document_ids[:5] if target.type == "FIRESTORE_COLLECTION" else None
            dec = authorize_any(
                env,
                runtime_ident.id,
                exposure["permission"],
                target.id,
                object_names=objs,
                now=now,
            )
            if dec.decision in (ALLOW, UNKNOWN):
                g.add_edge(
                    res.id,
                    target.id,
                    key="EXPOSES_DATA",
                    type="EXPOSES_DATA",
                    status="allow" if dec.decision == ALLOW else "unknown",
                    actions=[exposure["permission"]],
                    resources=[target.resource_name],
                    statements=dec.matched_bindings or dec.uncertainty_reasons,
                    via_role=runtime_ident.id,
                )

    _external_entry_points(g, env)
    return g


def edge_id(u: str, key: str, v: str) -> str:
    return f"{u}|{key}|{v}"


def to_cytoscape(
    g: nx.MultiDiGraph,
    highlight_nodes: set[str] | None = None,
    highlight_edges: set[str] | None = None,
    exposed: set[str] | None = None,
    compromised: set[str] | None = None,
) -> dict:
    highlight_nodes = highlight_nodes or set()
    highlight_edges = highlight_edges or set()
    exposed = exposed or set()
    compromised = compromised or set()
    nodes = []
    for nid in sorted(g.nodes):
        data = dict(g.nodes[nid])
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


def _external_entry_points(g: nx.MultiDiGraph, env: Environment) -> None:
    """Detect any public Firestore rule or external non-lab UID grant."""
    known_uids = {ident.uid for ident in env.identities if ident.uid}
    for rule in env.security_rules.rules:
        target_res = next((r for r in env.resources if r.collection_name == rule.collection), None)
        if target_res is None:
            continue
        if rule.allow_public:
            if PUBLIC not in g:
                g.add_node(PUBLIC, label="Public Internet (allow_public)", type="EXTERNAL", criticality=0, critical=False, credential_active=True, status="external")
            g.add_edge(PUBLIC, target_res.id, key="CAN_READ", type="CAN_READ", status="allow", actions=["firestore.documents.get"], resources=[target_res.resource_name], statements=[f"rule:{rule.id}"])
        for uid in rule.allowed_uids:
            if uid not in known_uids:
                ext_id = f"external:{uid}"
                if ext_id not in g:
                    g.add_node(ext_id, label=f"External UID {uid}", type="EXTERNAL", criticality=0, critical=False, credential_active=True, status="external")
                g.add_edge(ext_id, target_res.id, key="CAN_READ", type="CAN_READ", status="allow", actions=["firestore.documents.get"], resources=[target_res.resource_name], statements=[f"rule:{rule.id}"])


def external_exposure(g: nx.MultiDiGraph) -> dict:
    external_nodes = [n for n, d in g.nodes(data=True) if d.get("type") == "EXTERNAL"]
    exposed_resources = sorted(
        {v for u, v, d in g.edges(data=True) if u in external_nodes and d.get("type") in ATTACK_EDGES}
    )
    return {"external_principals": external_nodes, "exposed_resources": exposed_resources}
