"""Local web service. It listens on this computer only and stores nothing."""

from __future__ import annotations

from dataclasses import asdict
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from pwaudit import __version__, generator
from pwaudit.attack import SOURCE as SPEED_SOURCE
from pwaudit.attack import simulate
from pwaudit.audit import run_audit
from pwaudit.breach import SKIPPED, BreachChecker
from pwaudit.policy import Policy, evaluate
from pwaudit.report import audit_report, policy_report
from pwaudit.strength import assess
from pwaudit.vault import MAX_BYTES, VaultError, parse_csv

LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
WEB_DIR = Path(__file__).parent / "web"
DATA_DIR = Path(__file__).parent / "data"
MAX_BODY = MAX_BYTES * 2  # JSON escaping can grow the text

HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


class CheckRequest(BaseModel):
    password: str = Field(min_length=1, max_length=1000)
    context: list[str] = Field(default_factory=list, max_length=10)
    check_breaches: bool = True
    cards: int = Field(default=1, ge=1, le=10_000)


class AuditRequest(BaseModel):
    csv: str
    check_breaches: bool = True


class GenerateRequest(BaseModel):
    kind: str = Field(default="password", pattern="^(password|passphrase)$")
    length: int = Field(default=20, ge=generator.MIN_LENGTH, le=generator.MAX_LENGTH)
    lower: bool = True
    upper: bool = True
    digits: bool = True
    symbols: bool = True
    avoid_ambiguous: bool = False
    words: int = Field(default=5, ge=generator.MIN_WORDS, le=generator.MAX_WORDS)
    separator: str = Field(default="-", max_length=3)
    capitalise: bool = False


class PolicyReportRequest(BaseModel):
    policy: Policy
    organisation: str = Field(default="", max_length=100)


def _host_name(value: str) -> str:
    return value.rsplit(":", 1)[0] if not value.endswith("]") else value


def _refusal(request: Request) -> str | None:
    """Block other websites from driving this service through the user's browser.

    The Host check stops DNS rebinding. The Origin check stops cross-site requests.
    """
    host = request.headers.get("host", "")
    if _host_name(host) not in LOCAL_HOSTS:
        return "This service only answers on this computer."
    origin = request.headers.get("origin")
    if origin is not None and urlsplit(origin).netloc != host:
        return "Requests from other sites are not allowed."
    if request.method == "POST":
        if not request.headers.get("content-type", "").startswith("application/json"):
            return "Send JSON."
        length = request.headers.get("content-length", "")
        if not length.isdigit() or int(length) > MAX_BODY:
            return "The request is too large."
    return None


def create_app(checker: BreachChecker | None = None) -> FastAPI:
    app = FastAPI(
        title="Password Security Auditor",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    breaches = checker or BreachChecker()

    @app.middleware("http")
    async def guard(request: Request, call_next):
        problem = _refusal(request)
        response = (
            JSONResponse({"error": problem}, status_code=403)
            if problem
            else await call_next(request)
        )
        response.headers.update(HEADERS)
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, error: RequestValidationError):
        # The default handler repeats the submitted value, which could be a password.
        fields = sorted({str(item["loc"][-1]) for item in error.errors()})
        return JSONResponse({"error": f"Check these fields: {', '.join(fields)}"}, 422)

    @app.exception_handler(VaultError)
    async def bad_vault(_: Request, error: VaultError):
        return JSONResponse({"error": str(error)}, 400)

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.post("/api/check")
    def check(body: CheckRequest):
        breach = breaches.check(body.password) if body.check_breaches else SKIPPED
        result = assess(body.password, body.context, breach)
        return {
            **asdict(result),
            "label": result.label,
            "breach": asdict(breach),
            "attack": simulate(result.guesses_log10, body.cards),
            "speed_source": SPEED_SOURCE,
        }

    @app.post("/api/audit")
    def audit(body: AuditRequest):
        return run_audit(parse_csv(body.csv), breaches if body.check_breaches else None)

    @app.post("/api/audit/report")
    def report(body: AuditRequest):
        result = run_audit(parse_csv(body.csv), breaches if body.check_breaches else None)
        return HTMLResponse(audit_report(result))

    @app.post("/api/policy")
    def policy(body: Policy):
        return evaluate(body)

    @app.post("/api/policy/report")
    def policy_page(body: PolicyReportRequest):
        return HTMLResponse(policy_report(evaluate(body.policy), body.organisation))

    @app.post("/api/generate")
    def generate(body: GenerateRequest):
        try:
            if body.kind == "passphrase":
                value, bits = generator.generate_passphrase(
                    body.words, body.separator, body.capitalise
                )
            else:
                value, bits = generator.generate_password(
                    body.length,
                    body.lower,
                    body.upper,
                    body.digits,
                    body.symbols,
                    body.avoid_ambiguous,
                )
        except ValueError as error:
            return JSONResponse({"error": str(error)}, 400)
        return {"value": value, "bits": bits}

    @app.get("/api/sample")
    def sample():
        return PlainTextResponse((DATA_DIR / "sample_vault.csv").read_text(encoding="utf-8"))

    if WEB_DIR.is_dir():
        app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")
    return app
