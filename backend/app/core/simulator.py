"""Counterfactual security containment simulator for the AegisTwin Firebase Spark laboratory."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from ..schemas import AuthSession, ChangeOp, Environment
from .attack_analysis import analyze, path_elements
from .changes import apply_ops, describe_op, environment_revision
from .dependencies import evaluate_services
from .lab_model import REMEDIABLE_IDENTITIES, LabMap, approved_identities_baseline, utcnow
from .scoring import combined_score, disruption, risk_reduction
from .twin import build_graph, session_node_id, to_cytoscape
from .usage import usage_impact

TYPE_PRIORITY = {
    "RESTORE_APPROVED_ENTITLEMENTS": 0,
    "REVOKE_DOCUMENT_SERVICE_ACCESS": 1,
    "RESTRICT_SESSIONS_AND_CLAIMS": 2,
    "RESTRICT_SESSIONS": 3,
    "REMOVE_ELEVATED_CLAIMS_ONLY": 4,
    "DISABLE_FIREBASE_USER": 5,
    "STOP_APPLICATION_CLIENTS": 9,
}


@dataclass
class IncidentContext:
    incident_id: int
    affected_identity: str
    sessions: list[AuthSession] = field(default_factory=list)
    observed_resources: set[str] = field(default_factory=set)
    now: datetime | None = None
    observed_usage: list[dict] = field(default_factory=list)
    impersonatable_identities: set[str] = field(default_factory=set)
    deny_mutation_supported: bool = True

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
    _ = g
    strategies: list[Strategy] = []
    affected = env.identity(ctx.affected_identity)
    now_dt = ctx.now or utcnow()
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    revoke_ts = int(now_dt.timestamp())

    approved = approved_identities_baseline(lab)
    on_path = {n for p in before.get("paths", []) for n in p.get("nodes", [])}
    candidate_ids = sorted(
        (REMEDIABLE_IDENTITIES & on_path)
        | {s.identity_id for s in ctx.sessions if s.identity_id in REMEDIABLE_IDENTITIES}
        | ({ctx.affected_identity} if ctx.affected_identity in REMEDIABLE_IDENTITIES else set())
    )

    # 1. Restore drifted collection / Document Service entitlements on affected remediable identities
    entitlement_restore_ops: list[ChangeOp] = []
    for lid in candidate_ids:
        cur = env.identity(lid)
        base = approved.get(lid)
        if cur is None or base is None:
            continue
        extra_cols = [c for c in (cur.allowed_collections or []) if c not in base["allowed_collections"]]
        for col in extra_cols:
            entitlement_restore_ops.append(
                ChangeOp(
                    op="revoke_collection_entitlement",
                    target=lid,
                    target_type="lab_entitlements",
                    resource_name=cur.resource_name,
                    collection=col,
                    expected_previous=list(cur.allowed_collections),
                    proposed_new=list(base["allowed_collections"]),
                    description=f"Revoke excessive Firestore collection entitlement '{col}' from {cur.email}",
                )
            )
        if cur.document_service_invoke and not base["document_service_invoke"]:
            entitlement_restore_ops.append(
                ChangeOp(
                    op="revoke_document_service_access",
                    target=lid,
                    target_type="lab_entitlements",
                    resource_name=cur.resource_name,
                    document_service_invoke=False,
                    expected_previous=True,
                    proposed_new=False,
                    description=f"Revoke unauthorized Document Service invocation entitlement from {cur.email}",
                )
            )
    if entitlement_restore_ops:
        strategies.append(
            Strategy(
                id=f"RESTORE_APPROVED_ENTITLEMENTS:{ctx.affected_identity}",
                type="RESTORE_APPROVED_ENTITLEMENTS",
                title=f"Restore approved entitlements ({affected.name if affected else ctx.affected_identity})",
                explanation="Remove non-baseline Firestore collection or Document Service entitlements from lab_entitlements while preserving approved Reporting access.",
                ops=entitlement_restore_ops,
                targets=[ctx.affected_identity],
            )
        )

    # 2. Custom-claim & retained-session strategies (distinguish incomplete claim removal vs session-aware containment)
    claim_ops: list[ChangeOp] = []
    for lid in candidate_ids:
        cur = env.identity(lid)
        base = approved.get(lid)
        if cur is None or base is None:
            continue
        extra_claims = {k: v for k, v in (cur.custom_claims or {}).items() if k not in base["custom_claims"] or base["custom_claims"].get(k) != v}
        for k in sorted(extra_claims):
            if k not in base["custom_claims"]:
                claim_ops.append(
                    ChangeOp(
                        op="revoke_firebase_claim",
                        target=lid,
                        target_type="firebase_user",
                        resource_name=cur.resource_name,
                        claim_key=k,
                        expected_previous=cur.custom_claims.get(k),
                        proposed_new=None,
                        description=f"Remove elevated Firebase custom claim '{k}' from {cur.email}",
                    )
                )
    if claim_ops:
        strategies.append(
            Strategy(
                id=f"REMOVE_ELEVATED_CLAIMS_ONLY:{ctx.affected_identity}",
                type="REMOVE_ELEVATED_CLAIMS_ONLY",
                title=f"Remove elevated custom claims only ({affected.name if affected else ctx.affected_identity})",
                explanation="Remove elevated_role custom claims in Firebase Auth without adding dynamic session_controls. Leaves already-minted ID tokens valid until expiry.",
                ops=list(claim_ops),
                targets=[ctx.affected_identity],
            )
        )

        # Session-aware containment: remove elevated claim AND restrict stale sessions via session_controls
        session_ops = list(claim_ops)
        if affected is not None:
            session_ops.append(
                ChangeOp(
                    op="restrict_firebase_sessions",
                    target=affected.id,
                    target_type="session_controls",
                    resource_name=affected.resource_name,
                    min_auth_time=revoke_ts,
                    block_elevated_claims=True,
                    expected_previous={
                        "session_min_auth_time": affected.session_min_auth_time,
                        "block_elevated_claims": affected.block_elevated_claims,
                    },
                    proposed_new={"session_min_auth_time": revoke_ts, "block_elevated_claims": True},
                    description=f"Restrict stale elevated Firebase sessions via session_controls for {affected.email}",
                )
            )
        strategies.append(
            Strategy(
                id=f"RESTRICT_SESSIONS_AND_CLAIMS:{ctx.affected_identity}",
                type="RESTRICT_SESSIONS_AND_CLAIMS",
                title=f"Revoke elevated claim + restrict stale sessions ({affected.name if affected else ctx.affected_identity})",
                explanation="Remove elevated custom claim, revoke refresh tokens, and enforce session_controls (min_auth_time + block_elevated_claims) in Firestore Security Rules while preserving fresh baseline Reporting sessions.",
                ops=session_ops,
                targets=[ctx.affected_identity],
            )
        )

    # 3. Targeted Document Service invocation revocation (especially Scenario 4: legitimate document-caller performing abnormal collection)
    if affected is not None and affected.document_service_invoke and affected.id in REMEDIABLE_IDENTITIES:
        already_covered = any(
            o.op == "revoke_document_service_access" and o.target == affected.id
            for o in entitlement_restore_ops
        )
        if not already_covered:
            strategies.append(
                Strategy(
                    id=f"REVOKE_DOCUMENT_SERVICE_ACCESS:{affected.id}",
                    type="REVOKE_DOCUMENT_SERVICE_ACCESS",
                    title=f"Suspend Document Service invocation entitlement ({affected.name})",
                    explanation=f"Set document_service_invoke=false in lab_entitlements for {affected.email} and restrict active Document Service sessions without affecting Reporting Service (20%).",
                    ops=[
                        ChangeOp(
                            op="revoke_document_service_access",
                            target=affected.id,
                            target_type="lab_entitlements",
                            resource_name=affected.resource_name,
                            document_service_invoke=False,
                            expected_previous=True,
                            proposed_new=False,
                            description=f"Revoke Document Service invocation entitlement for {affected.email}",
                        ),
                        ChangeOp(
                            op="restrict_firebase_sessions",
                            target=affected.id,
                            target_type="session_controls",
                            resource_name=affected.resource_name,
                            min_auth_time=revoke_ts,
                            block_elevated_claims=False,
                            expected_previous={"session_min_auth_time": affected.session_min_auth_time},
                            proposed_new={"session_min_auth_time": revoke_ts},
                            description=f"Set session revocation watermark for {affected.email}",
                        ),
                    ],
                    targets=[affected.id],
                )
            )

    # 4. Dynamic session restriction alone (when session exists or behavioral spike requires fresh sign-in / claim block)
    if affected is not None and not affected.protected and not claim_ops and ctx.sessions:
        strategies.append(
            Strategy(
                id=f"RESTRICT_SESSIONS:{affected.id}",
                type="RESTRICT_SESSIONS",
                title=f"Enforce session restriction watermark ({affected.name})",
                explanation=f"Enforce session_controls.min_auth_time and block elevated claims in Firestore Rules for {affected.email}.",
                ops=[
                    ChangeOp(
                        op="restrict_firebase_sessions",
                        target=affected.id,
                        target_type="session_controls",
                        resource_name=affected.resource_name,
                        min_auth_time=revoke_ts,
                        block_elevated_claims=True,
                        description=f"Restrict existing sessions for {affected.email}",
                    )
                ],
                targets=[affected.id],
            )
        )

    # 5. Disable controlled Firebase Authentication identity (coarse containment)
    if affected is None or affected.protected or affected.id not in REMEDIABLE_IDENTITIES:
        strategies.append(
            Strategy(
                id=f"DISABLE_FIREBASE_USER:{ctx.affected_identity}",
                type="DISABLE_FIREBASE_USER",
                title=f"Disable Firebase identity ({ctx.affected_identity})",
                explanation="Protected runtime/controller identities cannot be disabled safely.",
                ops=[],
                targets=[ctx.affected_identity],
                applicable=False,
                inapplicable_reason=f"Identity '{ctx.affected_identity}' is protected from disablement.",
            )
        )
    else:
        strategies.append(
            Strategy(
                id=f"DISABLE_FIREBASE_USER:{affected.id}",
                type="DISABLE_FIREBASE_USER",
                title=f"Disable Firebase user ({affected.name})",
                explanation=f"Disable {affected.email} in Firebase Authentication and mark disabled=true in lab_entitlements/session_controls.",
                ops=[
                    ChangeOp(
                        op="set_firebase_user_enabled",
                        target=affected.id,
                        target_type="firebase_user",
                        resource_name=affected.resource_name,
                        enabled=False,
                        expected_previous=False,
                        proposed_new=True,
                        description=f"Disable Firebase Authentication user {affected.email}",
                    )
                ],
                targets=[affected.id],
            )
        )

    # 6. Simulation-only baseline reference
    strategies.append(
        Strategy(
            id="STOP_APPLICATION_CLIENTS",
            type="STOP_APPLICATION_CLIENTS",
            title="Shutdown local business service clients (Simulation Only)",
            explanation="Models stopping local Document/Reporting services without changing Firebase authorization; never applied live.",
            ops=[],
            targets=[],
            simulation_only=True,
            stop_clients=True,
        )
    )
    # Deduplicate applicable strategies carrying an identical normalized operation sequence
    seen_ops: set[tuple] = set()
    deduped: list[Strategy] = []
    for st in strategies:
        if not st.applicable or st.simulation_only:
            deduped.append(st)
            continue
        sig = tuple(
            (o.op, o.target, o.collection or "", o.claim_key or "", o.enabled, bool(o.block_elevated_claims))
            for o in st.ops
        )
        if sig in seen_ops:
            continue
        seen_ops.add(sig)
        deduped.append(st)
    return deduped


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
        "explanation": strategy.explanation,
        "applicable": strategy.applicable,
        "inapplicable_reason": strategy.inapplicable_reason,
        "simulation_only": strategy.simulation_only,
        "planned_changes": [describe_op(o, env) for o in strategy.ops],
        "ops": [o.model_dump(mode="json") for o in strategy.ops],
        "targets": list(strategy.targets),
        "critical_before": before["reachable_critical"],
        "unknown_critical_before": before["unknown_critical"],
    }
    if not strategy.applicable:
        return {
            **base,
            "critical_after": None,
            "risk_reduction": None,
            "disruption": None,
            "score": None,
            "unsafe": False,
            "unknown_outcome": False,
            "complete_containment": False,
            "services_affected": [],
            "services_preserved": [],
            "safety_warnings": [strategy.inapplicable_reason],
            "predicted_graph": None,
            "modifications": len(strategy.ops),
            "recommended": False,
        }

    if strategy.stop_clients:
        after_env = env.model_copy(deep=True)
        after_env.services_running = False
    else:
        after_env = apply_ops(env, strategy.ops)

    after, g_after = analyze_environment(after_env, ctx)
    a1 = len(after["reachable_critical"])
    services_after = evaluate_services(after_env)
    usage = usage_impact(env, after_env, ctx.observed_usage)
    r = risk_reduction(a0, a1)
    d = disruption(before_services, services_after)
    s = combined_score(r, d)

    warnings: list[str] = []
    new_exposure = sorted(set(after["reachable_critical"]) - set(before["reachable_critical"]))
    if new_exposure:
        warnings.append(f"UNSAFE: introduces new critical exposure to {', '.join(new_exposure)}")
    if after["unknown_critical"]:
        warnings.append(f"Critical security outcome UNKNOWN for {', '.join(after['unknown_critical'])}")
    if (
        ctx.sessions
        and any(o.op == "revoke_firebase_claim" for o in strategy.ops)
        and not any(o.op in ("restrict_firebase_sessions", "set_firebase_user_enabled") for o in strategy.ops)
    ):
        warnings.append(
            "Removing custom claims stops future elevated tokens but does NOT invalidate already-minted Firebase ID tokens carrying stale claims."
        )
    if strategy.stop_clients:
        warnings.append("Simulation-only reference; never executed live. Firebase entitlements remain unchanged.")
    if usage["broken"]:
        u0 = usage["broken"][0]
        warnings.append(
            f"Would deny {len(usage['broken'])} observed legitimate operation(s) (e.g. {u0['principal']} {u0['permission']})."
        )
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
        "affected_identities": sorted(
            {o.target for o in strategy.ops if o.target_type in ("firebase_user", "lab_entitlements", "session_controls")}
            | {ctx.affected_identity}
        ),
        "affected_resources": sorted(
            {o.collection for o in strategy.ops if o.collection}
            | {o.target for o in strategy.ops if o.target_type in ("firestore_rules", "document_service")}
        ),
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
            "explanation": "No critical Firestore collections are reachable from the incident's starting identities; containment risk reduction is not applicable.",
        }
    candidates = [
        r for r in results if r["applicable"] and not r.get("simulation_only") and not r.get("unsafe") and r.get("score") is not None
    ]
    full = [r for r in candidates if r["complete_containment"]]
    pool = full or [r for r in candidates if not r.get("unknown_outcome") and (r.get("risk_reduction") or 0) > 0]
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
        f"'{best['title']}' removes {round((best['risk_reduction'] or 0) * 100)}% of modelled critical-collection exposure "
        f"({len(best['critical_before'])} -> {len(best['critical_after'])}) with predicted disruption "
        f"{round(best['disruption'] * 100)}% (cost S = {best['score']:.2f})."
    ]
    if best["services_affected"]:
        parts.append(f"Predicted business disruption: {', '.join(best['services_affected'])}.")
    partial = [r for r in others if r.get("score") is not None and not r["complete_containment"] and not r.get("simulation_only")]
    if partial:
        parts.append(
            "Incomplete alternatives: "
            + "; ".join(f"{r['title']} leaves {len(r['critical_after'])} critical asset(s) reachable" for r in partial)
            + "."
        )
    if kind == "partial":
        parts.insert(0, "PARTIAL CONTAINMENT ONLY - no strategy removes all modelled critical exposure.")
    return {"strategy_id": best["strategy_id"], "kind": kind, "explanation": " ".join(parts)}


def run_simulation(env: Environment, ctx: IncidentContext, lab: LabMap) -> dict:
    before, g = analyze_environment(env, ctx)
    before_services = evaluate_services(env)
    strategies = generate_strategies(env, ctx, lab, before, g)
    results = [simulate_strategy(env, ctx, st, before, before_services) for st in strategies]
    recommendation = rank(results, len(before["reachable_critical"]))
    return {
        "environment_revision": environment_revision(env),
        "before_analysis": before,
        "before_services": before_services,
        "services_before": before_services,
        "strategies": results,
        "recommendation": recommendation,
    }
