"""Work out which accounts fall if one account's password leaks.

Three ways an attacker moves on:
  same     the other account uses the same password
  similar  the other account uses a variation that is easy to guess
  reset    the attacker controls an email inbox and resets accounts tied to it
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass


@dataclass(frozen=True)
class Links:
    same: list[list[int]]
    similar: list[list[int]]
    resets: dict[int, list[int]]  # inbox account -> accounts registered to that address

    def without(self, removed: set[int]) -> Links:
        """Links left once the removed accounts have new, unique passwords."""

        def keep(groups: list[list[int]]) -> list[list[int]]:
            kept = ([i for i in group if i not in removed] for group in groups)
            return [group for group in kept if len(group) > 1]

        # A reset ignores the target's password, so fixed targets stay reachable.
        return Links(keep(self.same), keep(self.similar), self.resets)


@dataclass(frozen=True)
class Step:
    account: int
    came_from: int
    via: str


def reach(start: int, links: Links) -> list[Step]:
    """Breadth-first search, so every account is reached by a shortest route."""
    membership: dict[int, list[tuple[str, int]]] = {}
    for kind, groups in (("same", links.same), ("similar", links.similar)):
        for index, group in enumerate(groups):
            for account in group:
                membership.setdefault(account, []).append((kind, index))

    seen = {start}
    used: set[tuple[str, int]] = set()
    steps: list[Step] = []
    queue = deque([start])
    while queue:
        current = queue.popleft()
        neighbours: list[tuple[int, str]] = []
        for key in membership.get(current, []):
            if key not in used:
                used.add(key)
                kind, index = key
                group = links.same[index] if kind == "same" else links.similar[index]
                neighbours += [(account, kind) for account in group]
        neighbours += [(account, "reset") for account in links.resets.get(current, [])]
        for account, via in neighbours:
            if account not in seen:
                seen.add(account)
                steps.append(Step(account, current, via))
                queue.append(account)
    return steps
