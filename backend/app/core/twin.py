"""Security digital twin: NetworkX graph of GCP service accounts, IAM permissions, impersonation, and workloads."""
from __future__ import annotations

from datetime import datetime

import networkx as nx

from ..schemas import Environment, ImpersonationSession
from .permissions import ALLOW, UNKNOWN, authorize, authorize_any

ATTACK_EDGES = {"CAN_IMPERSONATE", "CAN_READ", "CAN_INVOKE", "EXPOSES_DATA"}
RESOURCE_ACCESS = {
    "GCS_BUCKET": ("CAN_READ", ["storage.objects.get"]),
    "FIRESTORE_DATABASE": ("CAN_READ", ["datastore.entities.get"]),
    "CLOUD_RUN_SERVICE": ("CAN_INVOKE", ["run.routes.invoke"]),
}


def session_node_id(session: ImpersonationSession) -> str:
    return f"session:{session.id}"


def _principal_edges(g: nx.MultiDiGraph, env: Environment, source_node_id: str, principal_id: str, now: datetime | None = None) -> None:
    for res in env.resources:
        edge_type, perms = RESOURCE_ACCESS[res.type]
        allowed_perms, refs, targets, unknown = [], [], set(), False
        for perm in perms:
            objs = res.objects if res.type == "GCS_BUCKET" else None
            result, r, allowed_targets, _ = authorize_any(env, principal_id, perm, res.id, object_names=objs, now=now)
            if result == ALLOW:
                allowed_perms.append(perm)
                refs += r
                targets.update(allowed_targets)
            elif result == UNKNOWN:
                unknown = True
                refs += r
        if allowed_perms or unknown:
            g.add_edge(
                source_node_id,
                res.id,
                key=edge_type,
                type=edge_type,
                status="allow" if allowed_perms else "unknown",
                actions=allowed_perms,
                resources=sorted(targets),
                statements=sorted(set(refs)),
            )

    # Check impersonation paths only from real SA nodes (not from ephemeral access-token nodes themselves)
    if source_node_id == principal_id:
        for target_sa in env.identities:
            if target_sa.id == source_node_id:
                continue
            d_tok = authorize(env, principal_id, "iam.serviceAccounts.getAccessToken", target_identity_id=target_sa.id, now=now)
            d_oidc = authorize(env, principal_id, "iam.serviceAccounts.getOpenIdToken", target_identity_id=target_sa.id, now=now)
            perms_ok: list[str] = []
            refs_imp: list[str] = []
            has_unknown = False
            for perm, d in (("iam.serviceAccounts.getAccessToken", d_tok), ("iam.serviceAccounts.getOpenIdToken", d_oidc)):
                if d.decision == ALLOW:
                    perms_ok.append(perm)
                    refs_imp.extend(d.matched_bindings)
                elif d.decision == UNKNOWN:
                    has_unknown = True
                    refs_imp.extend(d.uncertainty_reasons)
            if perms_ok or has_unknown:
                g.add_edge(
                    source_node_id,
                    target_sa.id,
                    key="CAN_IMPERSONATE",
                    type="CAN_IMPERSONATE",
                    status="allow" if perms_ok else "unknown",
                    actions=perms_ok or ["iam.serviceAccounts.getAccessToken"],
                    resources=[target_sa.resource_name],
                    statements=sorted(set(refs_imp)),
                )


def build_graph(
    env: Environment,
    sessions: list[ImpersonationSession] | None = None,
    now: datetime | None = None,
) -> nx.MultiDiGraph:
    g = nx.MultiDiGraph()
    for ident in env.identities:
        sa_bindings = [b.role for b in (ident.iam_policy.bindings if ident.iam_policy else [])]
        proj_roles = [b.role for b in env.project_iam_policy.bindings if ident.member in b.members]
        res_roles = [
            f"{r.id}:{b.role}"
            for r in env.resources
            for b in (r.iam_policy.bindings if r.iam_policy else [])
            if ident.member in b.members
        ]
        g.add_node(
            ident.id,
            label=ident.name,
            type="SERVICE_ACCOUNT",
            email=ident.email,
            resource_name=ident.resource_name,
            arn=ident.resource_name,
            criticality=0,
            critical=False,
            protected=ident.protected,
            credential_active=ident.credential_active,
            disabled=ident.disabled,
            status="active" if ident.credential_active else "disabled",
            policies=sorted(set(proj_roles + res_roles + sa_bindings)),
        )

    for res in env.resources:
        g.add_node(
            res.id,
            label=res.name,
            type=res.type,
            resource_name=res.resource_name,
            arn=res.resource_name,
            criticality=res.criticality,
            critical=res.critical,
            protected=res.protected,
            monitoring=res.monitoring,
            status="active",
            object_count=len(res.objects),
        )

    from .dependencies import evaluate_services

    svc_eval = {s["id"]: s for s in evaluate_services(env)}
    for svc in env.services:
        ev = svc_eval.get(svc.id, {})
        g.add_node(
            svc.id,
            label=svc.name,
            type="APPLICATION_SERVICE",
            resource_name=None,
            arn=None,
            criticality=svc.criticality,
            critical=False,
            protected=False,
            status=ev.get("operational_status", "unknown"),
            status_reason=ev.get("reason"),
        )

    for ident in env.identities:
        _principal_edges(g, env, ident.id, ident.id, now=now)

    # Known short-lived impersonation tokens: removing Token Creator stops NEW minting, but an unexpired
    # access token remains active unless the target SA is disabled (or covered by deny/containment).
    for sess in sessions or []:
        target_sa = env.identity(sess.target_service_account)
        if target_sa is None:
            continue
        nid = session_node_id(sess)
        unexpired = sess.active_at(now) if now else (sess.status == "ACTIVE")
        effective_active = unexpired and not target_sa.disabled
        status_label = "active" if effective_active else ("sa_disabled" if target_sa.disabled else "expired")
        g.add_node(
            nid,
            label=f"{target_sa.name} token",
            type="IMPERSONATION_SESSION",
            resource_name=target_sa.resource_name,
            arn=None,
            criticality=0,
            critical=False,
            protected=False,
            credential_active=effective_active,
            status=status_label,
            issued_to=sess.source_identity,
            issued_at=sess.issued_at.isoformat(),
            expires_at=sess.expires_at.isoformat() if sess.expires_at else None,
            target_service_account=sess.target_service_account,
            role=sess.target_service_account,
        )
        g.add_edge(
            nid,
            sess.target_service_account,
            key="RUNS_AS",
            type="RUNS_AS",
            status="allow" if effective_active else "blocked",
            actions=[],
            resources=[],
            statements=[],
        )
        if effective_active:
            _principal_edges(g, env, nid, target_sa.id, now=now)

    # Cloud Run workload runtime identity + documented API data-exposure contract
    for res in env.resources:
        if res.type != "CLOUD_RUN_SERVICE" or not res.runtime_service_account:
            continue
        runtime_sa = env.identity(res.runtime_service_account)
        g.add_edge(res.id, res.runtime_service_account, key="RUNS_AS", type="RUNS_AS", status="allow", actions=[], resources=[], statements=[])
        for exposure in res.returns_data_from:
            target = env.resource(exposure["resource"])
            if runtime_sa is None or target is None:
                continue
            objs = (
                [o for o in target.objects if not exposure.get("object_prefix") or o.startswith(exposure["object_prefix"])]
                if target.type == "GCS_BUCKET"
                else None
            )
            result, refs, targets, _ = authorize_any(
                env,
                runtime_sa.id,
                exposure["permission"],
                target.id,
                object_names=objs,
                now=now,
            )
            if result in (ALLOW, UNKNOWN):
                g.add_edge(
                    res.id,
                    target.id,
                    key="EXPOSES_DATA",
                    type="EXPOSES_DATA",
                    status="allow" if result == ALLOW else "unknown",
                    actions=[exposure["permission"]],
                    resources=sorted(targets),
                    statements=refs,
                    via_role=runtime_sa.id,
                )

    _external_entry_points(g, env)

    for svc in env.services:
        g.add_edge(svc.id, svc.identity, key="DEPENDS_ON", type="DEPENDS_ON", status="allow", actions=[], resources=[], statements=[])
        for req in svc.requirements:
            g.add_edge(
                svc.id,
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


PUBLIC = "external:public"


def _external_entry_points(g: nx.MultiDiGraph, env: Environment) -> None:
    """Detect public (allUsers/allAuthenticatedUsers) or external non-lab IAM principals."""
    from .permissions import _collect_deny_policies, _deny_permission_matches, evaluate_cel_condition

    lab_members = {ident.member for ident in env.identities}
    system_prefixes = ("serviceAccount:service-",)
    system_suffixes = (".gserviceaccount.com",)  # Google-managed service agents typically @gcp-sa-* or @cloudservices

    def _is_external(member: str) -> bool:
        if member in ("allUsers", "allAuthenticatedUsers"):
            return True
        if member in lab_members:
            return False
        if "@gcp-sa-" in member or "@cloudservices.gserviceaccount.com" in member or "@compute-system." in member:
            return False
        return bool(member)

    def _denied_public_or_ext(member: str, permission: str, target_res) -> bool:
        for _, dp in _collect_deny_policies(env, target_res):
            for rule in dp.rules:
                if any(
                    p in (member, "principalSet://goog/public:all", "principalSet://goog/cloudresourcemanager.googleapis.com/allAuthenticatedUsers")
                    for p in rule.denied_principals
                ) and any(_deny_permission_matches(pat, permission) for pat in rule.denied_permissions):
                    return True
        return False

    def _ensure_ext_node(member: str) -> str:
        nid = PUBLIC if member in ("allUsers", "allAuthenticatedUsers") else f"external:{member}"
        if nid not in g:
            g.add_node(
                nid,
                label="Public Principal" if nid == PUBLIC else f"External ({member})",
                type="EXTERNAL_PRINCIPAL",
                criticality=0,
                critical=False,
                protected=False,
                credential_active=True,
                status="external",
            )
        return nid

    for res in env.resources:
        if not res.iam_policy:
            continue
        if res.type == "CLOUD_RUN_SERVICE" and not res.invoker_iam_checked:
            g.add_node(
                PUBLIC,
                label="Unauthenticated Internet",
                type="EXTERNAL_PRINCIPAL",
                criticality=0,
                critical=False,
                protected=False,
                credential_active=True,
                status="external",
            )
            g.add_edge(PUBLIC, res.id, key="CAN_INVOKE", type="CAN_INVOKE", status="allow", actions=["run.routes.invoke"], resources=[res.resource_name], statements=["invoker_iam_disabled"])
        perm = "run.routes.invoke" if res.type == "CLOUD_RUN_SERVICE" else ("datastore.entities.get" if res.type == "FIRESTORE_DATABASE" else "storage.objects.get")
        etype = "CAN_INVOKE" if res.type == "CLOUD_RUN_SERVICE" else "CAN_READ"
        for b in res.iam_policy.bindings:
            for m in b.members:
                if not _is_external(m):
                    continue
                if m in ("allUsers", "allAuthenticatedUsers") and res.type == "GCS_BUCKET" and res.public_access_prevention == "enforced":
                    continue
                if _denied_public_or_ext(m, perm, res):
                    continue
                cond_state, _ = evaluate_cel_condition(b.condition, resource_name=res.resource_name, resource_type=res.type, resource_tags=res.tags)
                if cond_state == "FALSE":
                    continue
                nid = _ensure_ext_node(m)
                st = "unknown" if cond_state == "UNKNOWN" else "allow"
                g.add_edge(nid, res.id, key=f"{etype}:{m}", type=etype, status=st, actions=[b.role], resources=[res.resource_name], statements=[m])

    for ident in env.identities:
        if not ident.iam_policy:
            continue
        for b in ident.iam_policy.bindings:
            if b.role not in ("roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountAdmin", "roles/iam.serviceAccountOpenIdTokenCreator"):
                continue
            for m in b.members:
                if not _is_external(m):
                    continue
                cond_state, _ = evaluate_cel_condition(b.condition, resource_name=ident.resource_name, resource_type="iam.googleapis.com/ServiceAccount")
                if cond_state == "FALSE":
                    continue
                nid = _ensure_ext_node(m)
                st = "unknown" if cond_state == "UNKNOWN" else "allow"
                g.add_edge(nid, ident.id, key=f"CAN_IMPERSONATE:{m}", type="CAN_IMPERSONATE", status=st, actions=["iam.serviceAccounts.getAccessToken"], resources=[ident.resource_name], statements=[m])


def external_exposure(g: nx.MultiDiGraph) -> dict:
    from .attack_analysis import analyze

    ext_nodes = sorted(n for n, d in g.nodes(data=True) if d.get("type") == "EXTERNAL_PRINCIPAL")
    if not ext_nodes:
        return {"entry_points": [], "reachable_critical": [], "unknown_critical": [], "paths": []}
    res = analyze(g, ext_nodes)
    return {
        "entry_points": ext_nodes,
        "reachable_critical": res["reachable_critical"],
        "unknown_critical": res["unknown_critical"],
        "paths": res["paths"],
    }
