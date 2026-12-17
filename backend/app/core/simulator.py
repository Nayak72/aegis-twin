"""GCP counterfactual containment simulator.

Every candidate strategy is applied to an independent deep copy of the Environment,
the security digital twin graph and legitimate dependencies are recomputed, and the
strategy is scored with S = 0.7 * (1 - R) + 0.3 * D. Nothing here mutates cloud state.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from ..schemas import ChangeOp, DenyPolicy, DenyRule, Environment, ImpersonationSession
from . import scoring
from .attack_analysis import analyze, path_elements
from .changes import apply_ops, describe_op, environment_revision, restore_policy_ops
from .dependencies import evaluate_services
from .lab_model import REMEDIABLE_IDENTITIES, REMEDIABLE_RESOURCES, LabMap, containment_prefix
from .twin import build_graph, session_node_id, to_cytoscape
from .usage import usage_impact

TYPE_PRIORITY = {
    "RESTORE_IAM_BINDINGS": 0,
    "REMOVE_IAM_ACCESS": 1,
    "DISABLE_SERVICE_ACCOUNT": 2,
    "COMBINED": 3,
    "APPLY_DENY_POLICY": 4,
    "STOP_APPLICATION_CLIENTS": 9,
}


@dataclass
class IncidentContext:
    incident_id: int
    affected_identity: str
    sessions: list[ImpersonationSession] = field(default_factory=list)
    observed_resources: set[str] = field(default_factory=set)
    now: datetime | None = None
    observed_usage: list[dict] = field(default_factory=list)
    impersonatable_identities: set[str] = field(default_factory=set)
    deny_mutation_supported: bool = False

    def start_nodes(self) -> list[str]:
        return [self.affected_identity] + [session_node_id(s) for s in self.sessions]


@dataclass
class Strategy:
    id: str
    type: str
    title: str
    explanation: str
    ops: list[ChangeOp]
    targets: list[str]
    applicable: bool = True
    inapplicable_reason: str = ""
    simulation_only: bool = False
    stop_clients: bool = False


def analyze_environment(env: Environment, ctx: IncidentContext) -> tuple[dict, object]:
    g = build_graph(env, ctx.sessions, ctx.now)
    return analyze(g, ctx.start_nodes(), ctx.observed_resources, ctx.now), g


def generate_strategies(env: Environment, ctx: IncidentContext, lab: LabMap, before: dict, g) -> list[Strategy]:
    strategies: list[Strategy] = []
    affected = env.identity(ctx.affected_identity)
    now = ctx.now
    policy_suffix = f"incident-{ctx.incident_id}"

    # 1. Restore approved IAM bindings on drifted remediable resources / service accounts along critical paths
    on_path = {n for p in before["paths"] for n in p["nodes"]}
    drift_targets = sorted((REMEDIABLE_RESOURCES & on_path) | {s.target_service_account for s in ctx.sessions if s.target_service_account in REMEDIABLE_IDENTITIES} | ({ctx.affected_identity} if ctx.affected_identity in REMEDIABLE_IDENTITIES else set()))
    restored_ops_by_target: dict[str, list[ChangeOp]] = {}
    for target in drift_targets:
        ops = restore_policy_ops(env, lab, target)
        if ops:
            restored_ops_by_target[target] = ops
            res_obj = env.resource(target)
            ident_obj = env.identity(target)
            label = res_obj.name if res_obj else (ident_obj.name if ident_obj else target)
            strategies.append(
                Strategy(
                    id=f"RESTORE_IAM_BINDINGS:{target}",
                    type="RESTORE_IAM_BINDINGS",
                    title=f"Restore approved IAM bindings ({label})",
                    explanation=(
                        f"Remove non-approved IAM binding members from {label} and preserve approved baseline bindings."
                    ),
                    ops=ops,
                    targets=[target],
                )
            )
    if not restored_ops_by_target:
        strategies.append(
            Strategy(
                id=f"RESTORE_IAM_BINDINGS:{ctx.affected_identity}",
                type="RESTORE_IAM_BINDINGS",
                title="Restore approved IAM bindings (no deviation)",
                explanation="Current lab IAM bindings already match the approved baseline.",
                ops=[],
                targets=[ctx.affected_identity],
                applicable=False,
                inapplicable_reason="no IAM configuration deviation from approved baseline",
            )
        )

    # 2. Targeted removal of specific dangerous access bindings from the affected identity
    # (critical for Scenario 4 where baseline legitimate access is abused without an IAM deviation)
    affected_member = affected.member if affected else None
    direct_remove_ops: list[ChangeOp] = []
    if affected_member and ctx.affected_identity in REMEDIABLE_IDENTITIES and ctx.affected_identity in g:
        for _, v, data in g.edges(ctx.affected_identity, data=True):
            if data.get("type") not in ("CAN_READ", "CAN_INVOKE") or data.get("status") != "allow":
                continue
            res = env.resource(v)
            if res is None or res.id not in REMEDIABLE_RESOURCES or not res.iam_policy:
                continue
            ttype = "cloud_run" if res.type == "CLOUD_RUN_SERVICE" else "bucket"
            for b in res.iam_policy.bindings:
                if affected_member in b.members:
                    op = ChangeOp(
                        op="remove_iam_binding_member",
                        target=res.id,
                        target_type=ttype,
                        resource_name=res.resource_name,
                        role=b.role,
                        member=affected_member,
                        expected_etag=res.iam_policy.etag,
                        description=f"Revoke {b.role} for {affected.email} on {res.name}",
                    )
                    if op not in direct_remove_ops:
                        direct_remove_ops.append(op)
    # Only surface explicit removal strategy if not already identical to a single baseline restoration strategy
    if direct_remove_ops and direct_remove_ops != restored_ops_by_target.get(direct_remove_ops[0].target):
        t_names = ", ".join(sorted({o.target for o in direct_remove_ops}))
        strategies.append(
            Strategy(
                id=f"REMOVE_IAM_ACCESS:{ctx.affected_identity}",
                type="REMOVE_IAM_ACCESS",
                title=f"Revoke {affected.name if affected else ctx.affected_identity} access ({t_names})",
                explanation=(
                    f"Remove the active IAM binding granting {affected.email} access to {t_names} "
                    "while leaving unrelated bindings and runtime service accounts untouched."
                ),
                ops=direct_remove_ops,
                targets=sorted({o.target for o in direct_remove_ops}),
            )
        )

    # 3. Temporarily disable eligible controlled Service Accounts
    disable_candidates: list[str] = []
    if affected and ctx.affected_identity in REMEDIABLE_IDENTITIES:
        disable_candidates.append(ctx.affected_identity)
    active_sessions = [s for s in ctx.sessions if s.active_at(now or s.issued_at)]
    for s in active_sessions:
        if s.target_service_account in REMEDIABLE_IDENTITIES and s.target_service_account not in disable_candidates:
            disable_candidates.append(s.target_service_account)
    if ctx.affected_identity in g:
        for _, v, d in g.edges(ctx.affected_identity, data=True):
            if d.get("type") == "CAN_IMPERSONATE" and d.get("status") == "allow" and v in REMEDIABLE_IDENTITIES and v not in disable_candidates:
                disable_candidates.append(v)
    for sa_id in disable_candidates:
        sa = env.identity(sa_id)
        if sa is None or sa.disabled:
            continue
        op = ChangeOp(
            op="set_service_account_enabled",
            target=sa_id,
            target_type="service_account",
            resource_name=sa.resource_name,
            enabled=False,
            description=f"Temporarily disable controlled service account {sa.email}",
        )
        note = (
            "Disabling an impersonated service account invalidates both new token minting and existing unexpired access tokens."
            if sa_id != ctx.affected_identity
            else "Disabling the affected service account halts all operations using this identity (including legitimate dependencies)."
        )
        strategies.append(
            Strategy(
                id=f"DISABLE_SERVICE_ACCOUNT:{sa_id}",
                type="DISABLE_SERVICE_ACCOUNT",
                title=f"Disable service account ({sa.name})",
                explanation=note,
                ops=[op],
                targets=[sa_id],
            )
        )

    # 4. Combined strategies when impersonation sessions exist
    ctx.impersonatable_identities = {
        v for _, v, d in (g.edges(ctx.affected_identity, data=True) if ctx.affected_identity in g else [])
        if d.get("type") == "CAN_IMPERSONATE" and d.get("status") == "allow"
    }
    for s in active_sessions:
        tid = s.target_service_account
        imp_restore = restored_ops_by_target.get(tid) or []
        ta = env.identity(tid)
        if imp_restore and ta and not ta.disabled and tid in REMEDIABLE_IDENTITIES:
            disable_op = ChangeOp(
                op="set_service_account_enabled",
                target=tid,
                target_type="service_account",
                resource_name=ta.resource_name,
                enabled=False,
                description=f"Temporarily disable impersonated service account {ta.email} to neutralize unexpired tokens",
            )
            strategies.append(
                Strategy(
                    id=f"COMBINED:remove-impersonation+disable-{tid}",
                    type="COMBINED",
                    title=f"Remove impersonation binding & disable {ta.name}",
                    explanation=(
                        f"Remove unauthorized Token Creator permission on {ta.name} AND temporarily disable {ta.name} "
                        "to invalidate already-issued short-lived credentials."
                    ),
                    ops=imp_restore + [disable_op],
                    targets=sorted({tid}),
                )
            )

    # 5. Optional IAM Deny v2 policy strategy (never required when deny admin is unavailable)
    deny_id = f"APPLY_DENY_POLICY:{ctx.affected_identity}"
    if not ctx.deny_mutation_supported or affected is None or ctx.affected_identity not in REMEDIABLE_IDENTITIES:
        strategies.append(
            Strategy(
                id=deny_id,
                type="APPLY_DENY_POLICY",
                title=f"IAM Deny v2 policy ({affected.name if affected else ctx.affected_identity})",
                explanation="",
                ops=[],
                targets=[ctx.affected_identity],
                applicable=False,
                inapplicable_reason="IAM Deny v2 policy administration unavailable in scoped standalone lab mode",
            )
        )
    else:
        denied_perms = sorted({a for _, _, d in g.edges(ctx.affected_identity, data=True) for a in d.get("actions", [])})
        dp = DenyPolicy(
            name=f"{containment_prefix()}{policy_suffix}",
            display_name=f"{containment_prefix()}{policy_suffix}",
            attachment_point=f"cloudresourcemanager.googleapis.com/projects/{env.project_id}",
            rules=[
                DenyRule(
                    denied_principals=[f"principal://iam.googleapis.com/projects/-/serviceAccounts/{affected.email}"],
                    denied_permissions=denied_perms or ["storage.objects.get"],
                )
            ],
        )
        strategies.append(
            Strategy(
                id=deny_id,
                type="APPLY_DENY_POLICY",
                title=f"Attach scoped IAM Deny v2 policy ({affected.name})",
                explanation="Attach an explicit IAM Deny v2 rule targeting only the anomalous permissions.",
                ops=[ChangeOp(op="put_deny_policy_rule", target="project", target_type="deny_policy", deny_policy=dp, description="Apply scoped IAM Deny v2 policy")],
                targets=[ctx.affected_identity],
            )
        )

    # 6. Simulation-only baseline: stop all application clients
    strategies.append(
        Strategy(
            id="STOP_APPLICATION_CLIENTS",
            type="STOP_APPLICATION_CLIENTS",
            title="Stop application clients (simulation baseline)",
            explanation="Simulation-only baseline: stop legitimate client traffic. Does not modify GCP IAM or invalidate tokens.",
            ops=[],
            targets=[],
            applicable=True,
            simulation_only=True,
            stop_clients=True,
        )
    )
    return strategies


def simulate_strategy(
    env: Environment,
    ctx: IncidentContext,
    strategy: Strategy,
    before: dict,
    before_services: list[dict],
) -> dict:
    a0 = len(before["reachable_critical"])
    base = {
        "strategy_id": strategy.id,
        "type": strategy.type,
        "title": strategy.title,
        "applicable": strategy.applicable,
        "inapplicable_reason": strategy.inapplicable_reason,
        "explanation": strategy.explanation,
        "simulation_only": strategy.simulation_only,
        "targets": strategy.targets,
        "planned_changes": [describe_op(o, env) for o in strategy.ops],
        "ops": [o.model_dump(mode="json") for o in strategy.ops],
        "critical_before": before["reachable_critical"],
    }
    if not strategy.applicable:
        return {
            **base,
            "critical_after": None,
            "risk_reduction": None,
            "disruption": None,
            "score": None,
            "complete_containment": False,
            "safety_warnings": [],
            "services": [],
            "recommended": False,
        }

    copy_env = env.model_copy(deep=True)
    after_env = apply_ops(copy_env, strategy.ops)
    if strategy.stop_clients:
        after_env.services_running = False
    after, g_after = analyze_environment(after_env, ctx)
    services_after = evaluate_services(after_env)
    usage = usage_impact(env, after_env, ctx.observed_usage)
    a1 = len(after["reachable_critical"])
    r = scoring.risk_reduction(a0, a1)
    d = scoring.disruption(services_after)
    s = scoring.combined_score(r, d)

    warnings: list[str] = []
    new_exposure = sorted(set(after["reachable_critical"]) - set(before["reachable_critical"]))
    if new_exposure:
        warnings.append(f"UNSAFE: introduces new critical exposure to {', '.join(new_exposure)}")
    if after["unknown_critical"]:
        warnings.append(f"Critical security outcome UNKNOWN for {', '.join(after['unknown_critical'])}")
    if ctx.sessions and any(o.op == "remove_iam_binding_member" and o.role == "roles/iam.serviceAccountTokenCreator" for o in strategy.ops) and not any(
        o.op == "set_service_account_enabled" and o.enabled is False for o in strategy.ops
    ):
        warnings.append(
            "Removing IAM impersonation permission stops new tokens but does NOT revoke already-issued unexpired access tokens."
        )
    if strategy.stop_clients:
        warnings.append("Simulation-only baseline; never executed live. Credentials and IAM remain unchanged.")
    if usage["broken"]:
        u0 = usage["broken"][0]
        warnings.append(f"Would deny {len(usage['broken'])} legitimate operation(s) seen in history (e.g. {u0['principal']} {u0['permission']}).")
    broken = [x for x in services_after if x["status"] != "PASS"]
    for b in broken:
        was_ok = next((x for x in before_services if x["id"] == b["id"]), {}).get("status") == "PASS"
        if was_ok:
            warnings.append(f"Predicted disruption: {b['name']} ({b['reason']})")

    removed = [p for p in before["paths"] if not any(q["nodes"] == p["nodes"] for q in after["paths"])]
    nodes, edges = path_elements(after)
    predicted_graph = to_cytoscape(g_after, nodes, edges, set(after["reachable_critical"]), {ctx.affected_identity})
    complete = a0 > 0 and a1 == 0 and not after["unknown_critical"] and not new_exposure
    return {
        **base,
        "critical_after": after["reachable_critical"],
        "unknown_critical_after": after["unknown_critical"],
        "attack_paths_removed": [p["labels"] for p in removed],
        "residual_paths": [p["labels"] for p in after["paths"]],
        "services": services_after,
        "services_affected": [x["name"] for x in broken],
        "services_preserved": [x["name"] for x in services_after if x["status"] == "PASS"],
        "affected_identities": sorted({o.target for o in strategy.ops if o.target_type == "service_account"} | {ctx.affected_identity}),
        "affected_resources": sorted({o.target for o in strategy.ops if o.target_type != "service_account"}),
        "risk_reduction": r,
        "disruption": d,
        "score": s,
        "unsafe": bool(new_exposure),
        "unknown_outcome": bool(after["unknown_critical"]),
        "complete_containment": complete,
        "safety_warnings": warnings,
        "predicted_graph": predicted_graph,
        "modifications": len(strategy.ops),
        "after_revision": environment_revision(after_env),
        "recommended": False,
        "observed_usage": {
            "checked": usage["observed_operations"],
            "preserved": usage["preserved"],
            "broken": [f"{u['principal']} {u['permission']} {u['resource_name']} (seen {u['count']}x)" for u in usage["broken"]],
        },
    }


def rank(results: list[dict], a0: int) -> dict:
    for r in results:
        r["recommended"] = False
    if a0 == 0:
        return {
            "strategy_id": None,
            "kind": "none",
            "explanation": "No critical assets are reachable from the incident's starting identities; risk reduction is not applicable.",
        }
    candidates = [
        r for r in results if r["applicable"] and not r.get("simulation_only") and not r.get("unsafe") and r.get("score") is not None
    ]
    full = [r for r in candidates if r["complete_containment"]]
    pool = full or [r for r in candidates if not r.get("unknown_outcome")]
    if not pool:
        return {"strategy_id": None, "kind": "none", "explanation": "No applicable, safe strategy with a known outcome was found."}

    def key(r):
        return (r["score"], r["modifications"], TYPE_PRIORITY.get(r["type"], 5), r["strategy_id"])

    pool.sort(key=key)
    best = pool[0]
    best["recommended"] = True
    kind = "complete" if full else "partial"
    others = [r for r in results if r is not best and r["applicable"]]
    parts = [
        f"'{best['title']}' removes {round((best['risk_reduction'] or 0) * 100)}% of modelled critical-asset exposure "
        f"({len(best['critical_before'])} -> {len(best['critical_after'])}) with predicted disruption "
        f"{round(best['disruption'] * 100)}% (cost S = {best['score']:.2f})."
    ]
    if best["services_affected"]:
        parts.append(f"It is predicted to disrupt: {', '.join(best['services_affected'])}.")
    partial = [r for r in others if r.get("score") is not None and not r["complete_containment"] and not r.get("simulation_only")]
    if partial:
        parts.append(
            "Incomplete strategies: "
            + "; ".join(f"{r['title']} leaves {len(r['critical_after'])} critical asset(s) reachable" for r in partial)
            + "."
        )
    if kind == "partial":
        parts.insert(0, "PARTIAL CONTAINMENT ONLY - no strategy removes all modelled critical exposure.")
    return {"strategy_id": best["strategy_id"], "kind": kind, "explanation": " ".join(parts)}


def run_simulation(env: Environment, ctx: IncidentContext, lab: LabMap) -> dict:
    original_revision = environment_revision(env)
    before, g = analyze_environment(env, ctx)
    before_services = evaluate_services(env)
    strategies = generate_strategies(env, ctx, lab, before, g)
    results = [simulate_strategy(env, ctx, s, before, before_services) for s in strategies]
    if environment_revision(env) != original_revision:
        raise RuntimeError("simulation mutated the source environment")
    recommendation = rank(results, len(before["reachable_critical"]))
    return {
        "environment_revision": original_revision,
        "before": before,
        "services_before": before_services,
        "strategies": results,
        "recommendation": recommendation,
    }
