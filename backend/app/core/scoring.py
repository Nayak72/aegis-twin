"""Containment scoring: risk reduction R, disruption D and combined cost S."""
from __future__ import annotations

RISK_WEIGHT = 0.7
DISRUPTION_WEIGHT = 0.3


def risk_reduction(a0: int, a1: int) -> float | None:
    """R = (A0 - A1) / A0; None (not applicable) when nothing critical was reachable."""
    if a0 == 0:
        return None
    return (a0 - a1) / a0


def disruption(service_results: list[dict]) -> float:
    """D = sum(weights of broken services) / sum(all weights). UNKNOWN counts as broken (conservative)."""
    total = sum(s["criticality"] for s in service_results)
    if total == 0:
        return 0.0
    broken = sum(s["criticality"] for s in service_results if s["status"] != "PASS")
    return broken / total


def combined_score(r: float | None, d: float) -> float | None:
    """S = 0.7 * (1 - R) + 0.3 * D (lower is better)."""
    if r is None:
        return None
    return round(RISK_WEIGHT * (1 - r) + DISRUPTION_WEIGHT * d, 4)
