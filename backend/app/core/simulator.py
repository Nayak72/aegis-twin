"""Counterfactual containment simulator.

Every strategy is applied to an independent deep copy of the environment, the
twin is rebuilt, attacker reachability and legitimate dependencies are
recomputed, and the strategy is scored. Nothing here performs AWS calls.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from ..schemas import ChangeOp, Environment, RoleSession
from . import scoring
from .attack_analysis import analyze, path_elements
from .changes import (apply_ops, deny_policy, describe_op, environment_revision, restore_policy_ops, restore_resource_policy_ops,
                      revoke_sessions_statement)
from .dependencies import evaluate_services
from .usage import usage_impact
from .lab_model import REMEDIABLE_IDENTITIES, REMEDIABLE_RESOURCES, LabMap, containment_prefix
from .twin import build_graph, session_node_id, to_cytoscape

TYPE_PRIORITY = {"RESTORE_APPROVED_POLICY": 0, "APPLY_TARGETED_DENY": 1, "COMBINED": 2, "DISABLE_LAB_ACCESS_KEY": 3,
                 "STOP_APPLICATION_CLIENTS": 9}


@dataclass
class IncidentContext:
    incident_id: int
    affected_identity: str
    sessions: list[RoleSession] = field(default_factory=list)
    observed_resources: set[str] = field(default_factory=set)
    now: datetime | None = None
    observed_usage: list[dict] = field(default_factory=list)  # legitimate operations seen in the event history
    assumable_roles: set[str] = field(default_factory=set)  # roles the affected identity can assume (filled during simulation)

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


def _first_hop_denies(g, analysis: dict, start: str) -> list[dict]:
    """Targeted deny statements for the first hop of every critical path leaving `start`."""
    statements: dict[str, set] = {}
    for p in analysis["paths"]:
        if p["start"] != start or p["status"] != "allow":
            continue
        nxt = p["nodes"][1]
        for u, v, data in g.edges(start, data=True):
            if v == nxt and data["type"] in ("CAN_READ", "CAN_INVOKE", "CAN_ASSUME") and data["status"] == "allow":
                # S3: deny the whole bucket, not just the objects that existed at analysis time.
                scope = [f"{g.nodes[v]['arn']}/*"] if g.nodes[v]["type"] == "S3_BUCKET" else (data["resources"] or [g.nodes[v]["arn"]])
                for a in data["actions"]:
                    statements.setdefault(a, set()).update(scope)
    return [{"Sid": f"AegisDeny{i}", "Effect": "Deny", "Action": [a], "Resource": sorted(r)}
            for i, (a, r) in enumerate(sorted(statements.items()))]


def generate_strategies(env: Environment, ctx: IncidentContext, lab: LabMap, before: dict, g) -> list[Strategy]:
    strategies: list[Strategy] = []
    prefix = containment_prefix()
    affected = env.identity(ctx.affected_identity)
    now = ctx.now
    policy_suffix = f"incident-{ctx.incident_id}"

    # A - restore approved policy for every starting principal (user + roles of known sessions)
    restore_targets = [ctx.affected_identity] + sorted({s.role_id for s in ctx.sessions})
    for target in restore_targets:
        ident = env.identity(target)
        title = f"Restore approved policy ({ident.name if ident else target})"
        sid = f"RESTORE_APPROVED_POLICY:{target}"
        if ident is None or target not in REMEDIABLE_IDENTITIES:
            strategies.append(Strategy(sid, "RESTORE_APPROVED_POLICY", title, "", [], [target], False,
                                       "target is not a remediable lab identity"))
            continue
        ops = restore_policy_ops(env, lab, target)
        if not ops:
            strategies.append(Strategy(sid, "RESTORE_APPROVED_POLICY", title,
                                       "Current inline policies already match the approved baseline.", [], [target], False,
                                       "no deviation from the approved baseline"))
            continue
        strategies.append(Strategy(sid, "RESTORE_APPROVED_POLICY", title,
                                   f"Replace the inline policies of {ident.name} with the approved least-privilege baseline "
                                   "and remove non-approved inline policies.", ops, [target]))

    # A2 - restore approved bucket policy for remediable buckets that are on a critical path and have drifted
    on_path = {n for p in before["paths"] for n in p["nodes"]}
    for bucket in sorted(REMEDIABLE_RESOURCES & on_path):
        ops = restore_resource_policy_ops(env, lab, bucket)
        if ops:
            res = env.resource(bucket)
            strategies.append(Strategy(f"RESTORE_APPROVED_RESOURCE_POLICY:{bucket}", "RESTORE_APPROVED_POLICY",
                                       f"Restore approved bucket policy ({res.name})",
                                       "Replace the bucket policy with the approved template, removing non-approved grants.",
                                       ops, [bucket]))
    resource_restores = [s for s in strategies if s.id.startswith("RESTORE_APPROVED_RESOURCE_POLICY:")]
    identity_restore = next((s for s in strategies if s.id == f"RESTORE_APPROVED_POLICY:{ctx.affected_identity}" and s.applicable), None)
    if resource_restores and identity_restore:
        ops = identity_restore.ops + [o for s in resource_restores for o in s.ops]
        strategies.append(Strategy("COMBINED:restore-identity+resource", "COMBINED", "Combined: restore identity and bucket policies",
                                   "Restore the affected identity's approved policies AND the approved bucket policy.",
                                   ops, sorted({o.target for o in ops})))

    # B - disable designated controlled credential
    sid = f"DISABLE_LAB_ACCESS_KEY:{ctx.affected_identity}"
    key = next((k for k in (affected.access_keys if affected else []) if k.designated), None)
    title = f"Disable designated access key ({affected.name if affected else ctx.affected_identity})"
    if affected is None or affected.type != "IAM_USER" or key is None:
        strategies.append(Strategy(sid, "DISABLE_LAB_ACCESS_KEY", title, "", [], [ctx.affected_identity], False,
                                   "no designated controlled lab access key for this identity"))
    elif key.status != "Active":
        strategies.append(Strategy(sid, "DISABLE_LAB_ACCESS_KEY", title, "", [], [ctx.affected_identity], False,
                                   "designated key is already inactive"))
    else:
        strategies.append(Strategy(sid, "DISABLE_LAB_ACCESS_KEY", title,
                                   "Deactivate the designated long-term access key of the affected identity. "
                                   "Already-issued temporary role sessions are NOT invalidated by this action.",
                                   [ChangeOp(op="set_access_key_status", target=ctx.affected_identity, access_key_id=key.access_key_id,
                                             status="Inactive", description="Deactivate designated controlled lab access key")],
                                   [ctx.affected_identity]))

    # C - targeted deny on the affected identity's dangerous first hops
    sid = f"APPLY_TARGETED_DENY:{ctx.affected_identity}"
    statements = _first_hop_denies(g, before, ctx.affected_identity) if affected else []
    title = f"Targeted deny ({affected.name if affected else ctx.affected_identity})"
    if not statements or ctx.affected_identity not in REMEDIABLE_IDENTITIES:
        strategies.append(Strategy(sid, "APPLY_TARGETED_DENY", title, "", [], [ctx.affected_identity], False,
                                   "no direct dangerous access from this identity to deny"))
        user_deny = None
    else:
        user_deny = ChangeOp(op="put_inline_policy", target=ctx.affected_identity, policy_name=f"{prefix}{policy_suffix}",
                             document=deny_policy(statements),
                             description="Attach scoped explicit Deny for the identity's dangerous first-hop access")
        acts = ", ".join(sorted({a for s in statements for a in s["Action"]}))
        strategies.append(Strategy(sid, "APPLY_TARGETED_DENY", title,
                                   f"Attach an explicit Deny for {acts} on the specific resources that lead to critical assets.",
                                   [user_deny], [ctx.affected_identity]))

    # Session containment (revoke sessions issued before now) + combined plan.
    # Known sessions come from evidence; roles the identity can assume may also have UNOBSERVED sessions (e.g. issued before
    # the evidence window or missed by event delivery), so they get a precautionary revocation option.
    active_sessions = [s for s in ctx.sessions if s.active_at(now or s.issued_at)]
    ctx.assumable_roles = {v for _, v, d in g.edges(ctx.affected_identity, data=True)
                           if d.get("type") == "CAN_ASSUME" and d.get("status") == "allow"} if ctx.affected_identity in g else set()
    known_roles = {s.role_id for s in active_sessions}
    precautionary = sorted((ctx.assumable_roles - known_roles) & REMEDIABLE_IDENTITIES)
    revoke_ops = []
    for role_id in sorted(known_roles | set(precautionary)):
        if role_id not in REMEDIABLE_IDENTITIES:
            continue
        revoke_ops.append(ChangeOp(op="put_inline_policy", target=role_id, policy_name=f"{prefix}revoke-{policy_suffix}",
                                   document=deny_policy([revoke_sessions_statement(now)]),
                                   description="Deny all actions for role sessions issued before now (AWS revoke-sessions pattern)"))
    if active_sessions or precautionary:
        roles = ", ".join(sorted(env.identity(o.target).name for o in revoke_ops if env.identity(o.target)))
        sid = "APPLY_TARGETED_DENY:revoke-sessions"
        label = "known" if active_sessions else "possible unobserved"
        if revoke_ops:
            strategies.append(Strategy(sid, "APPLY_TARGETED_DENY", f"Revoke {label} sessions ({roles})",
                                       "Attach a Deny-all policy conditioned on aws:TokenIssueTime to the role, invalidating "
                                       f"{label} already-issued sessions. New sessions remain possible if the caller can still assume the role.",
                                       revoke_ops, [o.target for o in revoke_ops]))
            restore_first = next((s for s in strategies if s.type == "RESTORE_APPROVED_POLICY" and s.applicable
                                  and s.targets == [ctx.affected_identity]), None)
            caller_ops = restore_first.ops if restore_first else ([user_deny] if user_deny else [])
            if caller_ops:
                how = "restore the caller's approved policy" if restore_first else "deny the caller's dangerous access"
                title = "Combined: contain caller + revoke sessions" if active_sessions else                     "Combined (precautionary): contain caller + revoke possible sessions"
                strategies.append(Strategy("COMBINED:caller+revoke-sessions", "COMBINED", title,
                                           f"Combined plan: {how} AND revoke {label} downstream role sessions"
                                           + ("." if active_sessions else " – guards against sessions issued before the evidence "
                                              "window, which the model cannot see."),
                                           caller_ops + revoke_ops, sorted({o.target for o in caller_ops + revoke_ops})))

    # D - stop application clients (simulation-only baseline)
    strategies.append(Strategy("STOP_APPLICATION_CLIENTS", "STOP_APPLICATION_CLIENTS", "Stop application clients (baseline)",
                               "Simulation-only baseline: stop all legitimate application activity. This does not invalidate "
                               "independently usable AWS credentials or sessions.", [], [], True, "", True, True))
    return strategies


def simulate_strategy(env: Environment, ctx: IncidentContext, strategy: Strategy, before: dict,
                      before_services: list[dict]) -> dict:
    a0 = len(before["reachable_critical"])
    base = {
        "strategy_id": strategy.id, "type": strategy.type, "title": strategy.title, "applicable": strategy.applicable,
        "inapplicable_reason": strategy.inapplicable_reason, "explanation": strategy.explanation,
        "simulation_only": strategy.simulation_only, "targets": strategy.targets,
        "planned_changes": [describe_op(o, env) for o in strategy.ops], "ops": [o.model_dump(mode="json") for o in strategy.ops],
        "critical_before": before["reachable_critical"],
    }
    if not strategy.applicable:
        return {**base, "critical_after": None, "risk_reduction": None, "disruption": None, "score": None,
                "complete_containment": False, "safety_warnings": [], "services": [], "recommended": False}

    copy_env = env.model_copy(deep=True)  # independent copy - original never mutated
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

    warnings = []
    new_exposure = sorted(set(after["reachable_critical"]) - set(before["reachable_critical"]))
    if new_exposure:
        warnings.append(f"UNSAFE: introduces new critical exposure to {', '.join(new_exposure)}")
    if after["unknown_critical"]:
        warnings.append(f"Critical security outcome UNKNOWN for {', '.join(after['unknown_critical'])}")
    unrevoked = ctx.assumable_roles - {o.target for o in strategy.ops if o.policy_name and "revoke" in o.policy_name}
    if unrevoked and not strategy.stop_clients and not any(o.policy_name and "revoke" in o.policy_name for o in strategy.ops):
        recent = [f"{r} last used {env.identity(r).last_used:%Y-%m-%d %H:%M} UTC" for r in sorted(unrevoked)
                  if env.identity(r) and env.identity(r).last_used]
        warnings.append(f"{ctx.affected_identity} can assume {', '.join(sorted(unrevoked))}: sessions issued outside the observed "
                        "evidence would not be modelled or revoked by this strategy" + (f" ({'; '.join(recent)})." if recent else "."))
    if strategy.type == "DISABLE_LAB_ACCESS_KEY" and ctx.sessions:
        warnings.append("Disabling a long-term access key does not revoke already-issued temporary role sessions.")
    if strategy.stop_clients:
        warnings.append("Simulation-only baseline; never executed live. Credentials remain valid.")
    if strategy.type == "COMBINED" or "revoke" in strategy.id:
        warnings.append("Session revocation denies ALL actions for sessions issued before the policy timestamp, including legitimate ones.")
    if usage["broken"]:
        warnings.append(f"Would deny {len(usage['broken'])} distinct operation(s) observed in legitimate activity "
                        f"(e.g. {usage['broken'][0]['principal']} {usage['broken'][0]['action']}).")
    broken = [x for x in services_after if x["status"] != "PASS"]
    for b in broken:
        was_ok = next((x for x in before_services if x["id"] == b["id"]), {}).get("status") == "PASS"
        if was_ok:
            warnings.append(f"Predicted outage: {b['name']} ({b['reason']})")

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
        "affected_identities": sorted({o.target for o in strategy.ops}),
        "affected_resources": sorted({a for o in strategy.ops if o.document for st in o.document.get("Statement", [])
                                      for a in (st.get("Resource") if isinstance(st.get("Resource"), list) else [st.get("Resource")])
                                      if a and a != "*"}),
        "risk_reduction": r, "disruption": d, "score": s,
        "unsafe": bool(new_exposure), "unknown_outcome": bool(after["unknown_critical"]),
        "complete_containment": complete, "safety_warnings": warnings,
        "predicted_graph": predicted_graph, "modifications": len(strategy.ops),
        "after_revision": environment_revision(after_env), "recommended": False,
        "observed_usage": {"checked": usage["observed_operations"], "preserved": usage["preserved"],
                           "broken": [f"{u['principal']} {u['action']} {u['arn']} (seen {u['count']}x)" for u in usage["broken"]]},
    }


def rank(results: list[dict], a0: int) -> dict:
    """Apply recommendation logic; mutates `recommended` flags and returns a recommendation summary."""
    for r in results:
        r["recommended"] = False
    if a0 == 0:
        return {"strategy_id": None, "kind": "none",
                "explanation": "No critical assets are reachable from the incident's starting identities; risk reduction is "
                               "not applicable and no containment is recommended on this basis."}
    candidates = [r for r in results if r["applicable"] and not r.get("simulation_only")
                  and not r.get("unsafe") and r.get("score") is not None]
    full = [r for r in candidates if r["complete_containment"]]
    pool = full or [r for r in candidates if not r.get("unknown_outcome")]
    if not pool:
        return {"strategy_id": None, "kind": "none", "explanation": "No applicable, safe strategy with a known outcome was found."}

    def key(r):
        restores = 0 if r["type"] in ("RESTORE_APPROVED_POLICY", "COMBINED") and any(o["op"] == "put_inline_policy" and
                                                                                    not o["policy_name"].startswith(containment_prefix())
                                                                                    for o in r["ops"]) else 1
        return (r["score"], r["modifications"], restores, TYPE_PRIORITY.get(r["type"], 5), r["strategy_id"])

    pool.sort(key=key)
    best = pool[0]
    best["recommended"] = True
    kind = "complete" if full else "partial"
    others = [r for r in results if r is not best and r["applicable"]]
    parts = [f"'{best['title']}' removes {round((best['risk_reduction'] or 0) * 100)}% of modelled critical-asset exposure "
             f"({len(best['critical_before'])} -> {len(best['critical_after'])}) with predicted disruption "
             f"{round(best['disruption'] * 100)}% (cost S = {best['score']:.2f})."]
    if best["services_affected"]:
        parts.append(f"It is predicted to break: {', '.join(best['services_affected'])}. No fully effective alternative avoids this.")
    ties = [r for r in pool[1:] if r["score"] == best["score"]]
    if ties:
        parts.append(f"Tied on score with {', '.join(t['title'] for t in ties)}; chosen by fewer modifications / "
                     "restoration of approved least privilege.")
    partial = [r for r in others if r.get("score") is not None and not r["complete_containment"] and not r.get("simulation_only")]
    if partial:
        parts.append("Partial strategies: " + "; ".join(f"{r['title']} leaves {len(r['critical_after'])} critical asset(s) reachable"
                                                        for r in partial) + ".")
    if kind == "partial":
        parts.insert(0, "PARTIAL CONTAINMENT ONLY - no strategy removes all modelled critical exposure.")
    return {"strategy_id": best["strategy_id"], "kind": kind, "explanation": " ".join(parts)}


def run_simulation(env: Environment, ctx: IncidentContext, lab: LabMap) -> dict:
    original_revision = environment_revision(env)
    before, g = analyze_environment(env, ctx)
    before_services = evaluate_services(env)
    strategies = generate_strategies(env, ctx, lab, before, g)
    results = [simulate_strategy(env, ctx, s, before, before_services) for s in strategies]
    if environment_revision(env) != original_revision:  # defensive: simulation must never mutate
        raise RuntimeError("simulation mutated the source environment")
    recommendation = rank(results, len(before["reachable_critical"]))
    return {"environment_revision": original_revision, "before": before, "services_before": before_services,
            "strategies": results, "recommendation": recommendation}
