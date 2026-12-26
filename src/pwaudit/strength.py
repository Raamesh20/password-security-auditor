"""Estimate how many guesses an attacker needs, and explain why.

Guess counts come from zxcvbn, which models how cracking tools work: common
words, keyboard runs, dates and predictable substitutions. This module turns
that number into a score and a plain explanation, and makes sure a password
already seen in a breach can never be rated well.
"""

from __future__ import annotations

import math
import threading
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import date

from zxcvbn import zxcvbn

from pwaudit.breach import BreachResult

MAX_ANALYSED = 72  # zxcvbn's own limit; extra characters only make guessing harder
LEAKED_SCORE = 5

# (log10 of guesses, score). Scores between points are interpolated.
_CURVE = [(0, 0), (6, 20), (8, 40), (11, 60), (15, 80), (20, 100)]
_BANDS = [(20, "very_weak"), (40, "weak"), (60, "fair"), (80, "strong"), (101, "very_strong")]

BAND_LABELS = {
    "leaked": "Leaked",
    "very_weak": "Very weak",
    "weak": "Weak",
    "fair": "Fair",
    "strong": "Strong",
    "very_strong": "Very strong",
}

# zxcvbn stores its word lists in a module-level dict, including the caller's
# context words, so concurrent calls could see each other's context.
_zxcvbn_lock = threading.Lock()


def _recent_years() -> list[str]:
    """zxcvbn's own year pattern stops at 2019, so newer years are supplied as words."""
    return [str(year) for year in range(2020, date.today().year + 2)]


@dataclass(frozen=True)
class Segment:
    """One recognisable part of a password, by position (never by value)."""

    start: int
    end: int
    kind: str
    explanation: str


@dataclass(frozen=True)
class Assessment:
    score: int
    band: str
    guesses_log10: float
    length: int
    segments: list[Segment] = field(default_factory=list)
    advice: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return BAND_LABELS[self.band]


def score_from_guesses(guesses_log10: float) -> int:
    if guesses_log10 <= 0:
        return 0
    for (x0, y0), (x1, y1) in zip(_CURVE, _CURVE[1:], strict=False):
        if guesses_log10 < x1:
            return int(y0 + (guesses_log10 - x0) / (x1 - x0) * (y1 - y0))
    return 100


def band_from_score(score: int) -> str:
    return next(name for limit, name in _BANDS if score < limit)


def assess(
    password: str,
    context: Iterable[str] = (),
    breach: BreachResult | None = None,
) -> Assessment:
    """Score a password. `context` holds words an attacker would try first,
    such as the username or site name."""
    if not password:
        return Assessment(0, "very_weak", 0.0, 0, [], ["Enter a password to check."])

    with _zxcvbn_lock:
        result = zxcvbn(
            password[:MAX_ANALYSED],
            user_inputs=[word for word in context if word] + _recent_years(),
            max_length=MAX_ANALYSED,
        )

    guesses_log10 = math.log10(max(1, int(result["guesses"])))
    segments = [_describe(match) for match in result["sequence"]]
    score = score_from_guesses(guesses_log10)
    band = band_from_score(score)
    if breach is not None and breach.status == "found":
        score, band = min(score, LEAKED_SCORE), "leaked"

    return Assessment(
        score=score,
        band=band,
        guesses_log10=round(guesses_log10, 2),
        length=len(password),
        segments=segments,
        advice=_advice(password, band, segments),
    )


def _describe(match: dict) -> Segment:
    kind, text = _explain(match)
    return Segment(match["i"], match["j"] + 1, kind, text)


def _explain(match: dict) -> tuple[str, str]:
    pattern = match["pattern"]
    if pattern == "dictionary":
        name = match["dictionary_name"]
        if name == "user_inputs":
            if match["matched_word"] in _recent_years():
                return "year", "A recent year"
            return "personal", "Matches your username or the site name"
        what = {
            "passwords": "On the list of most used passwords",
            "surnames": "A common surname",
            "male_names": "A common first name",
            "female_names": "A common first name",
        }.get(name, "A dictionary word")
        if match.get("l33t"):
            return "substitution", f"{what}, with symbol swaps that cracking tools undo"
        if match.get("reversed"):
            return "word", f"{what}, typed backwards"
        return "word", what
    if pattern == "spatial":
        return "keyboard", "A run of neighbouring keys"
    if pattern == "repeat":
        return "repeat", "The same characters repeated"
    if pattern == "sequence":
        return "sequence", "A simple sequence like abc or 123"
    if pattern == "regex":
        return "year", "A recent year"
    if pattern == "date":
        return "date", "A date"
    if len(match["token"]) <= 4:
        return "short", "Too short to slow an attacker down"
    return "random", "No known pattern"


def _advice(password: str, band: str, segments: list[Segment]) -> list[str]:
    tips: list[str] = []
    kinds = {segment.kind for segment in segments}
    if band == "leaked":
        tips.append("Stop using this password everywhere. Attackers already have it.")
    if band in {"leaked", "very_weak", "weak", "fair"}:
        tips.append("Use a password manager to create a random one, or join five random words.")
    if len(password) < 15:
        tips.append("Go longer. NIST asks for 15 or more characters without a second factor.")
    if "substitution" in kinds:
        tips.append("Swapping letters for symbols (a to @) adds almost nothing.")
    if kinds & {"year", "date"}:
        tips.append("Remove years and dates. They are among the first things attackers add.")
    if "personal" in kinds:
        tips.append("Keep your name, username and the site name out of the password.")
    if not tips:
        tips.append("Good password. Use it for one account only.")
    return tips
