"""Self-contained HTML reports. They print cleanly to PDF and never contain a password."""

from __future__ import annotations

from datetime import date
from html import escape

_STYLE = """
:root{color-scheme:light}
body{font:15px/1.55 "Segoe UI",system-ui,sans-serif;color:#1d2420;background:#fff;margin:0}
main{max-width:880px;margin:0 auto;padding:48px 32px}
h1{font-size:30px;line-height:1.2;margin:0 0 4px}h2{font-size:19px;margin:36px 0 10px}
.meta{color:#58635d;margin:0 0 28px}.score{font-size:52px;font-weight:700;line-height:1}
.facts{display:flex;flex-wrap:wrap;gap:12px 36px;padding:20px 0;border-block:1px solid #cfd8d2}
.facts b{display:block;font-size:24px}table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:9px 12px 9px 0;border-bottom:1px solid #dde4df;vertical-align:top}
th{font-size:13px;color:#58635d}tr{break-inside:avoid}.bad{color:#a4262c;font-weight:600}
.good{color:#1c6b45;font-weight:600}
@media print{main{padding:0}}
"""


def mask_username(username: str) -> str:
    """Keep enough to recognise the account, not enough to use it."""
    if not username:
        return ""
    local, at, domain = username.partition("@")
    return f"{local[:1]}***{at}{domain}"


def _page(title: str, body: str) -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{escape(title)}</title><style>{_STYLE}</style></head>"
        f"<body><main>{body}</main></body></html>"
    )


def reasons(account: dict) -> list[str]:
    found = []
    if account["breach"] == "found":
        found.append(f"seen {account['breach_count']:,} times in leaks")
    if account["reused"]:
        found.append("used on more than one account")
    if account["similar"]:
        found.append("a variation of another password")
    if account["band"] in {"very_weak", "weak", "fair"}:
        found.append(f"{account['band_label'].lower()} against guessing")
    return found


def audit_report(audit: dict, today: date | None = None) -> str:
    summary = audit["summary"]
    accounts = {a["id"]: a for a in audit["accounts"]}
    facts = [
        (summary["total"], "accounts checked"),
        (summary["leaked"], "with leaked passwords"),
        (summary["reused"], "sharing a password"),
        (summary["similar"], "using variations"),
        (summary["weak"], "weak but not leaked"),
    ]
    rows = "".join(
        f"<tr><td>{n}</td><td>{escape(a['name'])}<br><small>{escape(mask_username(a['username']))}"
        f"</small></td><td>{escape(a['category_label'])}</td><td>{a['risk']}</td>"
        f"<td>{escape('; '.join(reasons(a)).capitalize())}</td><td>{a['reach']}</td></tr>"
        for n, a in enumerate((accounts[i] for i in audit["plan"]), 1)
    )
    table = (
        "<table><thead><tr><th>#</th><th>Account</th><th>Type</th><th>Risk</th><th>Why</th>"
        f"<th>Accounts it exposes</th></tr></thead><tbody>{rows}</tbody></table>"
        if rows
        else "<p>No account needs action.</p>"
    )
    gaps = summary["breach_unknown"] + summary["breach_skipped"]
    warning = (
        f'<p class="bad">{gaps} accounts were not checked against known leaks, '
        "so this report may understate their risk.</p>"
        if gaps
        else ""
    )
    body = (
        f"<h1>Password audit report</h1><p class='meta'>{(today or date.today()):%d %B %Y}. "
        "Passwords are not included in this file.</p>"
        f"<p><span class='score'>{audit['health']}</span> out of 100</p>{warning}"
        "<div class='facts'>"
        + "".join(f"<div><b>{value}</b>{label}</div>" for value, label in facts)
        + f"</div><h2>Fix these first</h2>{table}"
        "<h2>How to read this</h2><p>Risk combines leaks, reuse, variations and guessability, "
        "then counts email and money accounts more heavily. The weights are judgement calls. "
        "Leak data comes from Have I Been Pwned. A password missing from it is not proven safe.</p>"
    )
    return _page("Password audit report", body)


def policy_report(result: dict, organisation: str = "", today: date | None = None) -> str:
    rows = "".join(
        f"<tr><td class='{'good' if f['passed'] else 'bad'}'>"
        f"{'Meets' if f['passed'] else 'Does not meet'}</td>"
        f"<td>{escape(f['title'])}<br><small>{f['level']}, section {f['section']}</small></td>"
        f"<td>{escape(f['why'])}</td><td>{escape(f['fix'] or '')}</td></tr>"
        for f in sorted(result["findings"], key=lambda f: (f["passed"], f["level"] != "SHALL"))
    )
    title = f"Password policy review: {organisation}" if organisation else "Password policy review"
    body = (
        f"<h1>{escape(title)}</h1><p class='meta'>{(today or date.today()):%d %B %Y}. "
        "Compared with NIST SP 800-63B-4.</p>"
        f"<p><span class='score'>{result['passed']}</span> of {result['total']} checks met</p>"
        f"<p>{result['failed_required']} required and {result['failed_recommended']} recommended "
        "items are not met.</p><table><thead><tr><th>Result</th><th>Check</th><th>Why it matters"
        f"</th><th>What to change</th></tr></thead><tbody>{rows}</tbody></table>"
        "<h2>Scope</h2><p>This covers 12 password checks from the guideline. It is a self-review "
        f"aid, not a certification. Source: {escape(result['source'])}</p>"
    )
    return _page(title, body)
