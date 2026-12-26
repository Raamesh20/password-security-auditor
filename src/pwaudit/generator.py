"""Create passwords and passphrases with the operating system's secure randomness."""

from __future__ import annotations

import math
import secrets
import string
from functools import lru_cache
from importlib import resources

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"
AMBIGUOUS = set("O0oIl1|")
MIN_LENGTH, MAX_LENGTH = 8, 128
MIN_WORDS, MAX_WORDS = 4, 12


@lru_cache(maxsize=1)
def wordlist() -> tuple[str, ...]:
    """The EFF large list: 7,776 words, about 12.9 bits each."""
    path = resources.files("pwaudit") / "data" / "eff_large_wordlist.txt"
    return tuple(path.read_text(encoding="utf-8").split())


def generate_password(
    length: int = 20,
    lower: bool = True,
    upper: bool = True,
    digits: bool = True,
    symbols: bool = True,
    avoid_ambiguous: bool = False,
) -> tuple[str, float]:
    """Return a password and its entropy in bits."""
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f"Length must be between {MIN_LENGTH} and {MAX_LENGTH}")
    classes = [
        chars
        for enabled, chars in [
            (lower, string.ascii_lowercase),
            (upper, string.ascii_uppercase),
            (digits, string.digits),
            (symbols, SYMBOLS),
        ]
        if enabled
    ]
    if not classes:
        raise ValueError("Choose at least one kind of character")
    if avoid_ambiguous:
        classes = ["".join(c for c in chars if c not in AMBIGUOUS) for chars in classes]
    pool = "".join(classes)

    # Redraw the whole password until every kind appears. Forcing one of each into
    # place and shuffling would make some passwords more likely than others.
    while True:
        password = "".join(secrets.choice(pool) for _ in range(length))
        if all(any(c in chars for c in password) for chars in classes):
            return password, _entropy(length, [len(chars) for chars in classes])


def _entropy(length: int, sizes: list[int]) -> float:
    """log2 of how many passwords contain every kind (inclusion and exclusion)."""
    total = 0
    for mask in range(1 << len(sizes)):
        kept = sum(size for i, size in enumerate(sizes) if not mask >> i & 1)
        total += (-1) ** mask.bit_count() * kept**length
    return round(math.log2(total), 1)


def generate_passphrase(
    words: int = 5, separator: str = "-", capitalise: bool = False
) -> tuple[str, float]:
    if not MIN_WORDS <= words <= MAX_WORDS:
        raise ValueError(f"Word count must be between {MIN_WORDS} and {MAX_WORDS}")
    if len(separator) > 3:
        raise ValueError("Separator can be at most 3 characters")
    source = wordlist()
    chosen = [secrets.choice(source) for _ in range(words)]
    if capitalise:
        chosen = [word.capitalize() for word in chosen]
    return separator.join(chosen), round(words * math.log2(len(source)), 1)
