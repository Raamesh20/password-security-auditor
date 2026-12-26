"""Create the data behind the public demo and the model parity test.

Everything comes from the fictional sample vault, so the demo never handles a real
password. Needs internet for the leak lookups.

    python scripts/build_demo.py
"""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from pwaudit.api import create_app
from pwaudit.audit import _resets
from pwaudit.categories import categorise
from pwaudit.paths import Links, reach
from pwaudit.risk import account_risk, health_score
from pwaudit.vault import parse_csv

OUT = Path(__file__).parents[1] / "web" / "src" / "demo"
PASSWORDS = [
    "P@ssw0rd123!",
    "Summer2026!",
    "maya-loves-tea",
    "correct horse battery staple",
    "velvet-tractor-mosaic-plank-orbit",
]
CARDS = [1, 10, 100, 1000]
OLD_POLICY = {"storage": "md5"}
MIXED_POLICY = {
    "min_length": 12,
    "mfa_required": True,
    "expiry_days": 0,
    "failed_attempt_limit": 10,
}
NIST_POLICY = {
    "min_length": 15,
    "composition_rules": False,
    "expiry_days": 0,
    "blocklist": True,
    "failed_attempt_limit": 10,
    "storage": "argon2id",
}


def expected_after_fixes(audit: dict, csv: str, fixed: set[int]) -> dict:
    """What the Python model says once `fixed` have new, unique passwords."""
    entries = parse_csv(csv).entries
    categories = {e.id: categorise(e) for e in entries}
    links = Links(
        audit["links"]["same"], audit["links"]["similar"], _resets(entries, categories)
    ).without(fixed)
    reused = {i for g in links.same for i in g}
    similar = {i for g in links.similar for i in g}
    risks = {
        a["id"]: account_risk(
            leaked=a["breach"] == "found" and a["id"] not in fixed,
            reused=a["id"] in reused,
            similar=a["id"] in similar,
            band="very_strong" if a["id"] in fixed else a["band"],
            reach=len(reach(a["id"], links)),
            category=a["category"],
        )
        for a in audit["accounts"]
    }
    health = health_score([(risks[a["id"]], a["category"]) for a in audit["accounts"]])
    return {
        "fixed": sorted(fixed),
        "health": health,
        "risks": list(risks.values()),
        "reach": [len(reach(e.id, links)) for e in entries],
    }


def main() -> None:
    client = TestClient(create_app(), base_url="http://127.0.0.1")

    def post(path: str, body: dict):
        response = client.post(path, json=body)
        response.raise_for_status()
        return response

    csv = client.get("/api/sample").text
    audit = post("/api/audit", {"csv": csv}).json()
    if audit["summary"]["breach_unknown"]:
        raise SystemExit("Some leak lookups failed. Try again.")
    policies = [OLD_POLICY, MIXED_POLICY, NIST_POLICY]
    demo = {
        "audit": audit,
        "auditReport": post("/api/audit/report", {"csv": csv}).text,
        "checks": [
            {
                "password": p,
                "byCards": {
                    str(n): post("/api/check", {"password": p, "cards": n}).json() for n in CARDS
                },
            }
            for p in PASSWORDS
        ],
        "policies": [post("/api/policy", p).json() for p in policies],
        "policyReports": [post("/api/policy/report", {"policy": p}).text for p in policies],
    }
    plan = audit["plan"]
    parity = [
        expected_after_fixes(audit, csv, set(f)) for f in ([], plan[:1], plan[:4], plan[3:9], plan)
    ]
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "data.json").write_text(json.dumps(demo, indent=1), encoding="utf-8", newline="\n")
    (OUT / "parity.json").write_text(json.dumps(parity), encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
