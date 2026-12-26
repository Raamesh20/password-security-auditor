"""Look passwords up in Have I Been Pwned without revealing them.

Only the first five characters of the SHA-1 hash leave this computer. The
service answers with every known hash sharing that prefix (hundreds of them) and
the comparison happens here. Padding hides the size of the real answer.
"""

from __future__ import annotations

import hashlib
import threading
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Literal

import httpx

API_URL = "https://api.pwnedpasswords.com/range/"
WORKERS = 8
MAX_CACHED_PREFIXES = 4096


@dataclass(frozen=True)
class BreachResult:
    """`unknown` means the lookup failed. It must never be shown as safe."""

    status: Literal["found", "not_found", "unknown", "skipped"]
    count: int = 0


SKIPPED = BreachResult("skipped")
UNKNOWN = BreachResult("unknown")


def _split_hash(password: str) -> tuple[str, str]:
    # SHA-1 is what the service indexes by. It is not used to protect anything here.
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    return digest[:5], digest[5:]


def parse_range(body: str) -> dict[str, int]:
    """Parse `SUFFIX:COUNT` lines, dropping padding entries (count 0)."""
    found: dict[str, int] = {}
    for line in body.splitlines():
        suffix, _, count = line.strip().partition(":")
        if suffix and count.isdigit() and int(count) > 0:
            found[suffix] = int(count)
    return found


class BreachChecker:
    """Caches answers by hash prefix, in memory only."""

    def __init__(self, transport: httpx.BaseTransport | None = None, timeout: float = 8.0):
        self._client = httpx.Client(
            transport=transport,
            timeout=timeout,
            headers={"User-Agent": "password-security-auditor", "Add-Padding": "true"},
        )
        self._cache: dict[str, dict[str, int]] = {}
        self._lock = threading.Lock()

    def close(self) -> None:
        self._client.close()

    def check(self, password: str) -> BreachResult:
        prefix, suffix = _split_hash(password)
        suffixes = self._range(prefix)
        if suffixes is None:
            return UNKNOWN
        count = suffixes.get(suffix, 0)
        return BreachResult("found", count) if count else BreachResult("not_found")

    def check_many(self, passwords: Iterable[str]) -> dict[str, BreachResult]:
        unique = list(dict.fromkeys(passwords))
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            return dict(zip(unique, pool.map(self.check, unique), strict=True))

    def _range(self, prefix: str) -> dict[str, int] | None:
        with self._lock:
            if prefix in self._cache:
                return self._cache[prefix]
        try:
            response = self._client.get(f"{API_URL}{prefix}")
            response.raise_for_status()
        except httpx.HTTPError:
            return None
        parsed = parse_range(response.text)
        with self._lock:
            if len(self._cache) >= MAX_CACHED_PREFIXES:
                self._cache.clear()
            self._cache[prefix] = parsed
        return parsed
