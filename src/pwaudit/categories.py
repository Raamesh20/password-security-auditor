"""Guess what kind of account a login is, because losing some costs far more."""

from __future__ import annotations

from pwaudit.vault import Entry

LABELS = {
    "email": "Email",
    "money": "Money",
    "work": "Work and cloud",
    "social": "Social",
    "shopping": "Shopping",
    "other": "Other",
}

# Checked in order; the first match wins.
_KEYWORDS = {
    "email": ("mail", "outlook", "live.com", "proton", "icloud", "accounts.google", "yahoo"),
    "money": (
        "bank",
        "paypal",
        "wise.com",
        "revolut",
        "stripe",
        "maybank",
        "cimb",
        "invest",
        "wallet",
        "coinbase",
        "binance",
        "touchngo",
    ),
    "work": (
        "github",
        "gitlab",
        "slack",
        "microsoft",
        "office",
        "aws.amazon",
        "cloud",
        "azure",
        "notion",
        "atlassian",
        "zoom",
        "work",
        "university",
        ".edu",
    ),
    "social": (
        "facebook",
        "instagram",
        "twitter",
        "x.com",
        "linkedin",
        "tiktok",
        "reddit",
        "discord",
        "whatsapp",
        "snapchat",
        "social",
        "chat",
    ),
    "shopping": (
        "amazon",
        "ebay",
        "shopee",
        "lazada",
        "etsy",
        "shop",
        "store",
        "grab",
        "foodpanda",
        "market",
    ),
}


def categorise(entry: Entry) -> str:
    host = entry.host.casefold()
    text = host or entry.name.casefold()
    for category, words in _KEYWORDS.items():
        for word in words:
            # Names with a dot are whole domains: "x.com" must not match "netflix.com".
            if "." in word.strip(".") and not word.startswith("."):
                if text == word or text.endswith("." + word) or text.startswith(word + "."):
                    return category
            elif word in text:
                return category
    return "other"
