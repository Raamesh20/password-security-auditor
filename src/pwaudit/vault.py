"""Read password exports from browsers and password managers.

Exports are read in memory and never written to disk.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from urllib.parse import urlsplit

MAX_ENTRIES = 2000
MAX_BYTES = 5 * 1024 * 1024

# Column names used by Chrome, Edge, Firefox, Safari, Bitwarden, LastPass,
# 1Password, KeePass and Dashlane.
_COLUMNS = {
    "password": ("password", "login_password"),
    "username": ("username", "login_username", "login name", "user name", "login", "email"),
    "url": ("url", "login_uri", "website", "web site", "urls", "uri"),
    "name": ("name", "title", "account"),
}


class VaultError(ValueError):
    """The file cannot be read as a password export. Messages never quote its contents."""


@dataclass(frozen=True)
class Entry:
    id: int
    name: str
    host: str
    username: str
    password: str = field(repr=False)  # keep it out of logs and tracebacks


@dataclass(frozen=True)
class Vault:
    entries: list[Entry]
    skipped: int


def host_of(url: str) -> str:
    url = url.strip()
    if not url:
        return ""
    try:
        host = urlsplit(url if "://" in url else f"//{url}").hostname or ""
    except ValueError:
        return ""
    return host.removeprefix("www.")


def parse_csv(text: str) -> Vault:
    if len(text.encode("utf-8", errors="ignore")) > MAX_BYTES:
        raise VaultError("The file is larger than 5 MB.")
    reader = csv.reader(io.StringIO(text.lstrip("\ufeff"), newline=""))
    try:
        header = [cell.strip().lower() for cell in next(reader)]
    except (StopIteration, csv.Error):
        raise VaultError("The file is empty or is not a CSV export.") from None

    index = {
        key: next((header.index(name) for name in names if name in header), None)
        for key, names in _COLUMNS.items()
    }
    if index["password"] is None:
        raise VaultError(
            "No password column found. Export as CSV from your browser or password manager."
        )

    entries: list[Entry] = []
    skipped = 0
    try:
        for row in reader:
            if not any(cell.strip() for cell in row):
                continue

            def cell(key: str, row: list[str] = row) -> str:
                position = index[key]
                return row[position] if position is not None and position < len(row) else ""

            password = cell("password")
            if not password:  # notes, cards and passkey-only logins
                skipped += 1
                continue
            if len(entries) >= MAX_ENTRIES:
                raise VaultError(f"The file has more than {MAX_ENTRIES:,} accounts.")
            host = host_of(cell("url"))
            entries.append(
                Entry(
                    id=len(entries),
                    name=(cell("name").strip() or host or "Unnamed account")[:120],
                    host=host[:253],
                    username=cell("username").strip()[:254],
                    password=password,
                )
            )
    except csv.Error:
        raise VaultError("The file is damaged or is not a CSV export.") from None

    if not entries:
        raise VaultError("The file has no accounts with passwords.")
    return Vault(entries, skipped)
