"""Turn a guess count into cracking time for different ways a site may store it.

Speeds are for one consumer graphics card (NVIDIA RTX 4090). Measured figures
are from the public hashcat 6.2.6 benchmark in SOURCE. Slow hashes are scaled
from the benchmark's cost setting to one a real site would use.
"""

from __future__ import annotations

from dataclasses import dataclass

SOURCE = "https://gist.github.com/Chick3nman/32e662a5bb63bc4f51b847bb422222fd"

_BCRYPT_COST5 = 184_000  # 32 iterations
_PBKDF2_999 = 8_865_700  # 999 iterations
_MEMORY_BANDWIDTH = 1_008e9  # bytes per second, RTX 4090 specification
_ARGON2_BYTES = 64 * 1024 * 1024 * 3  # 64 MiB written on each of 3 passes


@dataclass(frozen=True)
class Scenario:
    id: str
    name: str
    guesses_per_second: float
    basis: str  # measured | scaled | calculated | assumed
    note: str


SCENARIOS = [
    Scenario(
        "online",
        "Guessing on the login page",
        100 / 3600,
        "assumed",
        "Assumes the site allows 100 tries an hour",
    ),
    Scenario(
        "argon2id",
        "Argon2id (64 MiB, 3 passes)",
        _MEMORY_BANDWIDTH / _ARGON2_BYTES,
        "calculated",
        "Upper limit set by the card's memory speed, not a benchmark",
    ),
    Scenario(
        "bcrypt",
        "bcrypt (cost 12)",
        _BCRYPT_COST5 * 2**5 / 2**12,
        "scaled",
        "Scaled from the cost 5 benchmark",
    ),
    Scenario(
        "pbkdf2",
        "PBKDF2-SHA256 (600,000 rounds)",
        _PBKDF2_999 * 999 / 600_000,
        "scaled",
        "Scaled from the 999 round benchmark",
    ),
    Scenario(
        "sha256",
        "SHA-256, unsuitable for passwords",
        21_975.5e6,
        "measured",
        "Built for speed, which helps the attacker",
    ),
    Scenario("md5", "MD5, long broken", 164.1e9, "measured", "Still found in old databases"),
    Scenario(
        "ntlm",
        "NTLM, used by Windows",
        288.5e9,
        "measured",
        "What an attacker gets from a stolen Windows domain",
    ),
]

_UNITS = [
    (60, 1, "second"),
    (3600, 60, "minute"),
    (86400, 3600, "hour"),
    (86400 * 30.44, 86400, "day"),
    (86400 * 365.25, 86400 * 30.44, "month"),
]
_YEAR = 86400 * 365.25


def humanise(seconds: float) -> str:
    if seconds < 1:
        return "Instantly"
    for limit, size, unit in _UNITS:
        if seconds < limit:
            value = int(seconds / size)
            return f"{value} {unit}{'' if value == 1 else 's'}"
    years = seconds / _YEAR
    if years < 1000:
        value = int(years)
        return f"{value} year{'' if value == 1 else 's'}"
    for limit, size, unit in [(1e6, 1e3, "thousand"), (1e9, 1e6, "million")]:
        if years < limit:
            return f"{int(years / size)} {unit} years"
    return "Over a billion years"


def simulate(guesses_log10: float, cards: int = 1) -> list[dict]:
    """Average-case time: zxcvbn's guess count is when this password is reached."""
    results = []
    for scenario in SCENARIOS:
        speed = scenario.guesses_per_second
        if scenario.id != "online":  # more hardware does not beat a login limit
            speed *= max(1, cards)
        # Cap the exponent so extremely long passwords cannot overflow a float.
        seconds = 10 ** min(guesses_log10, 300) / speed
        results.append(
            {
                "id": scenario.id,
                "name": scenario.name,
                "guesses_per_second": speed,
                "basis": scenario.basis,
                "note": scenario.note,
                "seconds": seconds,
                "display": humanise(seconds),
            }
        )
    return results
