"""Command line interface."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import threading
import webbrowser
from pathlib import Path

from pwaudit import __version__, generator
from pwaudit.attack import simulate
from pwaudit.audit import run_audit
from pwaudit.breach import SKIPPED, BreachChecker
from pwaudit.report import audit_report, reasons
from pwaudit.strength import assess
from pwaudit.vault import MAX_BYTES, VaultError, parse_csv


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # Windows consoles may not default to UTF-8
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except (VaultError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    except OSError as error:
        print(f"Error: {error.strerror or 'could not complete the operation'}", file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pwaudit", description="Local-first password audit")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(required=True, metavar="command")

    serve = commands.add_parser("serve", help="open the web interface")
    serve.add_argument("--port", type=int, default=8787)
    serve.add_argument("--no-browser", action="store_true")
    serve.set_defaults(run=_serve)

    check = commands.add_parser("check", help="check one password (typed, never an argument)")
    check.add_argument("--offline", action="store_true", help="skip the leak lookup")
    check.set_defaults(run=_check)

    audit = commands.add_parser("audit", help="audit a CSV export")
    audit.add_argument("file", type=Path)
    audit.add_argument("--offline", action="store_true", help="skip the leak lookup")
    audit.add_argument("--json", action="store_true", help="print the full result as JSON")
    audit.add_argument("--report", type=Path, help="write an HTML report here")
    audit.add_argument(
        "--fail-under",
        type=int,
        default=0,
        metavar="SCORE",
        help="exit with 1 if the health score is lower",
    )
    audit.set_defaults(run=_audit)

    generate = commands.add_parser("generate", help="create a password or passphrase")
    generate.add_argument("--words", type=int, help="make a passphrase with this many words")
    generate.add_argument("--length", type=int, default=20)
    generate.set_defaults(run=_generate)
    return parser


def _serve(args: argparse.Namespace) -> int:
    import uvicorn

    from pwaudit.api import create_app

    url = f"http://127.0.0.1:{args.port}"
    print(f"Password Security Auditor is running at {url}\nPress Ctrl+C to stop.")
    if not args.no_browser:
        threading.Timer(1.0, webbrowser.open, [url]).start()
    uvicorn.run(create_app(), host="127.0.0.1", port=args.port, log_level="warning")
    return 0


def _check(args: argparse.Namespace) -> int:
    password = getpass.getpass("Password: ")
    if not password:
        raise ValueError("no password entered")
    breach = SKIPPED if args.offline else BreachChecker().check(password)
    result = assess(password, breach=breach)
    print(f"{result.label} ({result.score}/100)")
    print(
        {
            "found": f"Seen {breach.count:,} times in known leaks",
            "not_found": "Not found in known leaks",
            "unknown": "Leak lookup failed, so this is not confirmed safe",
            "skipped": "Leak lookup skipped",
        }[breach.status]
    )
    for row in simulate(result.guesses_log10):
        print(f"  {row['name']:<38}{row['display']}")
    for tip in result.advice:
        print(f"- {tip}")
    return 0


def _audit(args: argparse.Namespace) -> int:
    if args.file.stat().st_size > MAX_BYTES:
        raise VaultError("The file is larger than 5 MB.")
    try:
        text = args.file.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        raise VaultError("The file is not UTF-8 text. Export it again as CSV.") from None
    result = run_audit(parse_csv(text), None if args.offline else BreachChecker())
    if args.report:
        args.report.write_text(audit_report(result), encoding="utf-8")
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        _print_audit(result)
        if args.report:
            print(f"\nReport saved to {args.report}")
    return 1 if result["health"] < args.fail_under else 0


def _print_audit(result: dict) -> None:
    summary = result["summary"]
    print(f"Health score: {result['health']}/100 across {summary['total']} accounts")
    print(
        f"{summary['leaked']} leaked, {summary['reused']} reused, "
        f"{summary['similar']} similar, {summary['weak']} weak"
    )
    if summary["breach_unknown"]:
        print(f"{summary['breach_unknown']} leak lookups failed. Those are not confirmed safe.")
    accounts = {a["id"]: a for a in result["accounts"]}
    if result["plan"]:
        print("\nFix first:")
    for number, account in enumerate((accounts[i] for i in result["plan"][:10]), 1):
        print(
            f"{number:>3}. {account['name']} (risk {account['risk']}): "
            f"{'; '.join(reasons(account))}"
        )


def _generate(args: argparse.Namespace) -> int:
    if args.words is not None:
        value, bits = generator.generate_passphrase(args.words)
    else:
        value, bits = generator.generate_password(args.length)
    print(value)
    print(f"{bits} bits of entropy", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
