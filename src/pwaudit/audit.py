"""Run the full audit. The result never contains a password."""

from __future__ import annotations

from collections import Counter, defaultdict

from pwaudit.breach import SKIPPED, BreachChecker, BreachResult
from pwaudit.categories import LABELS, categorise
from pwaudit.paths import Links, reach
from pwaudit.risk import MODEL, account_risk, health_score
from pwaudit.similarity import same_groups, similar_groups
from pwaudit.strength import BAND_LABELS, assess
from pwaudit.vault import Entry, Vault


def run_audit(vault: Vault, checker: BreachChecker | None = None) -> dict:
    """Audit a vault. Pass no checker to stay fully offline."""
    entries = vault.entries
    breaches: dict[str, BreachResult] = (
        checker.check_many(entry.password for entry in entries) if checker else {}
    )
    categories = {entry.id: categorise(entry) for entry in entries}
    links = Links(same_groups(entries), similar_groups(entries), _resets(entries, categories))
    reused = {i for group in links.same for i in group}
    varied = {i for group in links.similar for i in group}

    accounts = []
    for entry in entries:
        breach = breaches.get(entry.password, SKIPPED)
        strength = assess(
            entry.password, [entry.username, entry.username.split("@")[0], entry.name], breach
        )
        steps = reach(entry.id, links)
        account = {
            "id": entry.id,
            "name": entry.name,
            "host": entry.host,
            "username": entry.username,
            "category": categories[entry.id],
            "category_label": LABELS[categories[entry.id]],
            "score": strength.score,
            "band": strength.band,
            "band_label": BAND_LABELS[strength.band],
            "length": strength.length,
            "breach": breach.status,
            "breach_count": breach.count,
            "reused": entry.id in reused,
            "similar": entry.id in varied,
            "reach": len(steps),
        }
        account["risk"] = account_risk(
            leaked=breach.status == "found",
            reused=account["reused"],
            similar=account["similar"],
            band=strength.band,
            reach=len(steps),
            category=account["category"],
        )
        accounts.append(account)

    plan = sorted(
        (a for a in accounts if a["risk"] > 0), key=lambda a: (-a["risk"], -a["reach"], a["id"])
    )
    statuses = Counter(a["breach"] for a in accounts)
    return {
        "health": health_score([(a["risk"], a["category"]) for a in accounts]),
        "accounts": accounts,
        "plan": [a["id"] for a in plan],
        "links": {
            "same": links.same,
            "similar": links.similar,
            "resets": [{"inbox": k, "accounts": v} for k, v in links.resets.items()],
        },
        "summary": {
            "total": len(accounts),
            "skipped": vault.skipped,
            "leaked": statuses["found"],
            "breach_unknown": statuses["unknown"],
            "breach_skipped": statuses["skipped"],
            "reused": len(reused),
            "similar": len(varied),
            "weak": sum(a["band"] in {"very_weak", "weak"} for a in accounts),
            "worst_reach": max((a["reach"] for a in accounts), default=0),
        },
        "model": MODEL,
    }


def _resets(entries: list[Entry], categories: dict[int, str]) -> dict[int, list[int]]:
    """An inbox can reset every account registered with its address."""
    registered: dict[str, list[int]] = defaultdict(list)
    for entry in entries:
        if "@" in entry.username:
            registered[entry.username.casefold()].append(entry.id)
    resets = {}
    for entry in entries:
        if categories[entry.id] == "email":
            targets = [i for i in registered.get(entry.username.casefold(), []) if i != entry.id]
            if targets:
                resets[entry.id] = targets
    return resets
