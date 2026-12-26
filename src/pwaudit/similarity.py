"""Group accounts that share a password, or use small variations of one."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from itertools import combinations

from pwaudit.vault import Entry

_LEET = str.maketrans(
    {"@": "a", "4": "a", "3": "e", "1": "i", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t"}
)
_EDGES = re.compile(r"^[^a-z]+|[^a-z]+$")
MIN_BASE = 5
EDIT_LIMIT = 2
MAX_PAIRWISE = 800  # above this many different passwords, skip the slower comparison


def base_form(password: str, site_words: Iterable[str] = ()) -> str:
    """Strip what people change between sites: case, symbol swaps, numbers and
    symbols on the ends, and the site's own name."""
    text = password.casefold()
    for word in site_words:
        if len(word) >= 3 and word in text and len(text) - len(word) >= MIN_BASE:
            text = text.replace(word, "")
    text = _EDGES.sub("", text)
    return re.sub(r"[^a-z]", "", text.translate(_LEET))


def within_edits(a: str, b: str, limit: int = EDIT_LIMIT) -> bool:
    """True if at most `limit` single-character edits separate the two."""
    if abs(len(a) - len(b)) > limit:
        return False
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(
                min(previous[j] + 1, current[-1] + 1, previous[j - 1] + (char_a != char_b))
            )
        if min(current) > limit:
            return False
        previous = current
    return previous[-1] <= limit


def same_groups(entries: list[Entry]) -> list[list[int]]:
    groups: dict[str, list[int]] = defaultdict(list)
    for entry in entries:
        groups[entry.password].append(entry.id)
    return [members for members in groups.values() if len(members) > 1]


def similar_groups(entries: list[Entry]) -> list[list[int]]:
    """Groups of accounts whose passwords differ but are variations of each other."""
    owners: dict[str, list[int]] = defaultdict(list)
    bases: dict[str, set[str]] = defaultdict(set)
    for entry in entries:
        owners[entry.password].append(entry.id)
        base = base_form(entry.password, _site_words(entry))
        if len(base) >= MIN_BASE:
            bases[base].add(entry.password)

    parent = {password: password for password in owners}

    def find(item: str) -> str:
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    for passwords in bases.values():
        first, *rest = passwords
        for other in rest:
            parent[find(other)] = find(first)

    candidates = [p for p in owners if len(p) >= 8]
    if len(candidates) <= MAX_PAIRWISE:
        letters = {p: set(p) for p in candidates}
        for a, b in combinations(candidates, 2):
            # Two edits change at most four distinct characters: a cheap first filter.
            if len(letters[a] ^ letters[b]) <= 2 * EDIT_LIMIT and within_edits(a, b):
                parent[find(b)] = find(a)

    merged: dict[str, list[str]] = defaultdict(list)
    for password in owners:
        merged[find(password)].append(password)
    return [
        sorted(i for password in passwords for i in owners[password])
        for passwords in merged.values()
        if len(passwords) > 1
    ]


def _site_words(entry: Entry) -> list[str]:
    words = [label for label in entry.host.casefold().split(".")[:-1] if label]
    words += re.findall(r"[a-z]+", entry.name.casefold())
    return sorted(set(words), key=lambda word: (-len(word), word))
