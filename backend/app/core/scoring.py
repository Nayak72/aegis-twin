"""Containment scoring: risk reduction R, disruption D and combined cost S."""
from __future__ import annotations

RISK_WEIGHT = 0.7
DISRUPTION_WEIGHT = 0.3


def risk_reduction(a0: int, a1: int) -> float | None:
    """R = (A0 - A1) / A0; None (not applicable) when nothing critical was reachable."""
    if a0 == 0:
        return None
    return (a0 - a1) / a0


def disruption(service_results: list[dict], after_results: list[dict] | None = None) -> float:
    """D = sum(weights of broken services) / sum(all weights). UNKNOWN counts as broken (conservative)."""
    items = after_results if after_results is not None else service_results
    total = sum(s.get("criticality", 0) for s in items)
    if total == 0:
        return 0.0
    if after_results is None:
        broken = sum(s.get("criticality", 0) for s in items if s.get("status") != "PASS")
        return broken / total
    before_by_id = {s.get("id"): s.get("status") for s in service_results}
    broken = sum(
        s.get("criticality", 0)
        for s in after_results
        if s.get("status") != "PASS" and before_by_id.get(s.get("id"), "PASS") == "PASS"
    )
    return broken / total


def combined_score(r: float | None, d: float) -> float | None:
    """S = 0.7 * (1 - R) + 0.3 * D (lower is better)."""
    if r is None:
        return None
    return round(RISK_WEIGHT * (1 - r) + DISRUPTION_WEIGHT * d, 4)
