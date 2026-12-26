"""Compare the original scoring with the current one on the same passwords.

Weak set:   dictionary words changed the way people change them, kept only if Have I
            Been Pwned confirms that exact password has leaked.
Strong set: random 16 character passwords and random five word passphrases.

Neither scorer gets the leak answer, so this measures the scoring alone.

    python benchmark/compare.py            use the saved weak set
    python benchmark/compare.py --refresh  rebuild it (needs internet)
"""

from __future__ import annotations

import ast
import json
import math
import random
import string
import sys
from collections import Counter
from pathlib import Path

from pwaudit.breach import BreachChecker
from pwaudit.generator import SYMBOLS, wordlist
from pwaudit.strength import assess

HERE = Path(__file__).parent
WEAK_FILE = HERE / "leaked_variations.json"
SEED = 20261227
OLD_STRONG = {"Strong", "Very Strong"}
NEW_STRONG = {"strong", "very_strong"}


def old_analyzer():
    """Load only the scoring class from the original app, without opening its window."""
    source = (HERE.parent / "legacy" / "darkleak2.0.py").read_text(encoding="utf-8")
    wanted = {"SYMBOLS", "COMMON_PASSWORDS", "KEYBOARD_PATTERNS", "PasswordAnalyzer"}
    body = [
        node
        for node in ast.parse(source).body
        if (isinstance(node, ast.ClassDef) and node.name in wanted)
        or (isinstance(node, ast.Assign) and node.targets[0].id in wanted)
    ]
    scope = {"math": math}
    exec(compile(ast.Module(body, []), "legacy", "exec"), scope)
    return scope["PasswordAnalyzer"]


def build_weak(rng: random.Random) -> list[str]:
    leet = str.maketrans("aeos", "@30$")
    shapes = [
        lambda w: w.capitalize() + str(rng.randint(1990, 2024)) + "!",
        lambda w: w.capitalize() + "123!",
        lambda w: w.translate(leet).capitalize() + str(rng.randint(1, 99)),
        lambda w: w.capitalize() + "@" + str(rng.randint(1, 999)),
        lambda w: w.capitalize() + w.capitalize() + "1!",
    ]
    words = rng.sample([w for w in wordlist() if 5 <= len(w) <= 8], 500)
    candidates = [shapes[i % len(shapes)](word) for i, word in enumerate(words)]
    results = BreachChecker().check_many(candidates)
    if any(r.status == "unknown" for r in results.values()):
        raise SystemExit("Some lookups failed. Try again.")
    return [p for p in candidates if results[p].status == "found"]


def build_strong(rng: random.Random) -> list[str]:
    pool = string.ascii_letters + string.digits + SYMBOLS
    randoms = ["".join(rng.choice(pool) for _ in range(16)) for _ in range(150)]
    phrases = ["-".join(rng.sample(wordlist(), 5)) for _ in range(150)]
    return randoms + phrases


def main() -> None:
    rng = random.Random(SEED)
    if "--refresh" in sys.argv:
        WEAK_FILE.write_text(json.dumps(build_weak(rng), indent=0), encoding="utf-8")
    weak = json.loads(WEAK_FILE.read_text(encoding="utf-8"))
    strong = build_strong(random.Random(SEED))
    old = old_analyzer()

    def old_ok(password: str) -> bool:
        return old.analyze(password)["label"] in OLD_STRONG

    def new_ok(password: str) -> bool:
        return assess(password).band in NEW_STRONG

    print(f"{'':44}{'Original':>10}{'Current':>10}")
    for title, items in [
        (f"Leaked passwords rated strong ({len(weak)})", weak),
        ("Random passwords rated strong (150)", strong[:150]),
        ("Passphrases rated strong (150)", strong[150:]),
    ]:
        rates = [100 * sum(map(rule, items)) / len(items) for rule in (old_ok, new_ok)]
        print(f"{title:44}{rates[0]:>9.1f}%{rates[1]:>9.1f}%")
    print("Current bands for leaked set:", dict(Counter(assess(p).band for p in weak)))


if __name__ == "__main__":
    main()
