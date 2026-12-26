"""Rank accounts by what to fix first.

The weights are judgement calls, not measurements. They sit in one place and are
sent to the interface with every audit so both use the same numbers.
"""

from __future__ import annotations

MODEL = {
    "leaked": 50,
    "reused": 25,
    "similar": 12,
    "band": {"leaked": 0, "very_weak": 30, "weak": 20, "fair": 8, "strong": 0, "very_strong": 0},
    "reach_each": 1,
    "reach_max": 15,
    "category": {
        "email": 1.5,
        "money": 1.4,
        "work": 1.2,
        "social": 1.0,
        "shopping": 1.0,
        "other": 0.9,
    },
}


def account_risk(
    *, leaked: bool, reused: bool, similar: bool, band: str, reach: int, category: str
) -> int:
    points = MODEL["band"][band]
    points += MODEL["leaked"] if leaked else 0
    points += MODEL["reused"] if reused else 0
    points += MODEL["similar"] if similar else 0
    if points == 0:
        return 0  # a strong, unique password needs no action, whatever it could reach
    points += min(MODEL["reach_max"], reach * MODEL["reach_each"])
    return min(100, int(points * MODEL["category"][category] + 0.5))


def health_score(risks: list[tuple[int, str]]) -> int:
    """100 is best. Important accounts count for more."""
    weight = sum(MODEL["category"][category] for _, category in risks)
    if not weight:
        return 100
    lost = sum(risk * MODEL["category"][category] for risk, category in risks)
    return int(100 - lost / weight + 0.5)
