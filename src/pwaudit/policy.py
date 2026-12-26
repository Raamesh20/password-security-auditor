"""Compare an organisation's password rules with NIST SP 800-63B-4 (August 2025)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

SOURCE = "https://pages.nist.gov/800-63-4/sp800-63b.html"
SLOW_HASHES = {"argon2id", "bcrypt", "scrypt", "pbkdf2"}
Storage = Literal[
    "argon2id", "bcrypt", "scrypt", "pbkdf2", "sha256", "sha1", "md5", "ntlm", "plaintext"
]


@dataclass(frozen=True)
class Policy:
    min_length: int = 8
    max_length: int = 64
    mfa_required: bool = False
    composition_rules: bool = True
    expiry_days: int = 90  # 0 means passwords do not expire
    blocklist: bool = False
    hints: bool = False
    security_questions: bool = False
    allows_paste: bool = True
    allows_all_characters: bool = True
    checks_whole_password: bool = True
    failed_attempt_limit: int = 0  # 0 means no limit
    storage: Storage = "bcrypt"


def evaluate(policy: Policy) -> dict:
    required = 8 if policy.mfa_required else 15
    factor = "with a second factor" if policy.mfa_required else "without a second factor"
    limit = policy.failed_attempt_limit
    checks = [
        (
            "min_length",
            "Minimum length",
            "SHALL",
            "3.1.1.2",
            policy.min_length >= required,
            f"Passwords used {factor} need at least {required} characters.",
            f"Raise the minimum from {policy.min_length} to {required}.",
        ),
        (
            "max_length",
            "Maximum length",
            "SHOULD",
            "3.1.1.2",
            policy.max_length >= 64,
            "Allow at least 64 characters so passphrases fit.",
            "Raise the maximum to 64 or more.",
        ),
        (
            "composition",
            "No forced character types",
            "SHALL",
            "3.1.1.2",
            not policy.composition_rules,
            "Rules like one capital and one symbol lead to predictable passwords.",
            "Remove the character rules and rely on length and a blocklist.",
        ),
        (
            "expiry",
            "No routine expiry",
            "SHALL",
            "3.1.1.2",
            policy.expiry_days == 0,
            "Regular changes push people to small variations. Change only after a compromise.",
            "Stop routine expiry and force a change when there is evidence of a leak.",
        ),
        (
            "blocklist",
            "Leaked password blocklist",
            "SHALL",
            "3.1.1.2",
            policy.blocklist,
            "New passwords must be compared with known common and leaked ones.",
            "Check new passwords against a breach list such as Have I Been Pwned.",
        ),
        (
            "hints",
            "No public hints",
            "SHALL",
            "3.1.1.2",
            not policy.hints,
            "A hint shown before sign-in helps the attacker as much as the owner.",
            "Remove password hints.",
        ),
        (
            "questions",
            "No security questions",
            "SHALL",
            "3.1.1.2",
            not policy.security_questions,
            "Answers can often be found or guessed.",
            "Replace security questions with a proper recovery method.",
        ),
        (
            "paste",
            "Password managers can paste",
            "SHOULD",
            "3.1.1.2",
            policy.allows_paste,
            "Blocking paste makes password managers harder to use.",
            "Allow paste in password fields.",
        ),
        (
            "characters",
            "Spaces and Unicode accepted",
            "SHOULD",
            "3.1.1.2",
            policy.allows_all_characters,
            "People should be able to use spaces and any language.",
            "Accept all printable characters, spaces and Unicode.",
        ),
        (
            "whole",
            "Whole password is checked",
            "SHALL",
            "3.1.1.2",
            policy.checks_whole_password,
            "Cutting a password short silently weakens it.",
            "Verify the full password without truncating it.",
        ),
        (
            "rate_limit",
            "Failed attempts are limited",
            "SHALL",
            "3.2.2",
            0 < limit <= 100,
            "Allow no more than 100 failed attempts in a row on one account.",
            "Limit failed attempts, with growing delays before a lock.",
        ),
        (
            "storage",
            "Stored with a slow, salted hash",
            "SHALL",
            "3.1.1.2",
            policy.storage in SLOW_HASHES,
            "Stored passwords must resist guessing after a database is stolen.",
            "Move to Argon2id, bcrypt, scrypt or PBKDF2 with a salt for each password.",
        ),
    ]
    findings = [
        {
            "id": i,
            "title": title,
            "level": level,
            "section": section,
            "passed": passed,
            "why": why,
            "fix": None if passed else fix,
        }
        for i, title, level, section, passed, why, fix in checks
    ]
    failed_shall = sum(f["level"] == "SHALL" and not f["passed"] for f in findings)
    failed_should = sum(f["level"] == "SHOULD" and not f["passed"] for f in findings)
    return {
        "findings": findings,
        "passed": sum(f["passed"] for f in findings),
        "total": len(findings),
        "failed_required": failed_shall,
        "failed_recommended": failed_should,
        "source": SOURCE,
    }
