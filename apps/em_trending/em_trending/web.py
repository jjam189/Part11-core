"""The EM trending web app: sign in, enter and correct results, see trends and excursions,
build and sign the monthly review, and run the verification checks.

Sign-in uses the demo identity provider (see demo_idp.py) and keeps the access token in a
cookie. Each signature asks for the password again, which issues a fresh token, because the
core refuses a signature without a recent authentication.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import asdict
from datetime import date, datetime, timedelta
from importlib import resources
from urllib.parse import parse_qs, quote
from zoneinfo import ZoneInfo

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup

from part11core import review as core_review
from part11core.api import connect
from part11core.db import verify_audit_chain
from part11core.errors import (AuditContextError, AuthenticationError, AuthorizationError,
                               ReauthenticationRequired, RetryableError, SignatureRejected,
                               is_control_error)
from part11core.identity import Principal
from part11core.integrity import verify_chain_independently
from part11core.signatures import record_signatures, sign_record

from . import chart, store, summary
from .demo_idp import DemoIdentityProvider
from .trends import classify

COOKIE = "em_session"
SITE_TZ = ZoneInfo("America/New_York")
MEANING_FOR_ROLE = {"Reviewer": "REVIEWED", "Approver": "APPROVED"}


class LoginRequired(Exception):
    pass


class Forbidden(Exception):
    pass


def create_app(dsn: str, idp: DemoIdentityProvider | None = None, secure_cookies: bool = False) -> FastAPI:
    idp = idp or DemoIdentityProvider()
    validator = idp.validator()
    secret = secrets.token_bytes(32)
    names = {a.oid: a.name for a in idp.accounts}
    package = resources.files(__package__)

    app = FastAPI(title="EM trending (demo)", docs_url=None, redoc_url=None, openapi_url=None)
    app.mount("/static", StaticFiles(directory=str(package / "static")), name="static")
    templates = Jinja2Templates(directory=str(package / "templates"))
    templates.env.filters["who"] = lambda actor: names.get(actor, actor)
    templates.env.filters["local"] = lambda t: t.astimezone(SITE_TZ).strftime("%d %b %Y %H:%M") if t else ""
    templates.env.filters["day"] = lambda t: t.astimezone(SITE_TZ).strftime("%d %b %Y") if t else ""

    # ---------------------------------------------------------------- helpers

    def current(request: Request) -> Principal:
        token = request.cookies.get(COOKIE)
        if not token:
            raise LoginRequired()
        try:
            return validator.validate(token)
        except AuthenticationError:
            raise LoginRequired() from None

    def require(request: Request, *roles: str) -> Principal:
        user = current(request)
        if roles and not (set(roles) & user.roles):
            raise Forbidden(f"This page needs the {' or '.join(roles)} role.")
        return user

    def csrf_for(request: Request) -> str:
        token = request.cookies.get(COOKIE, "")
        return hmac.new(secret, token.encode(), hashlib.sha256).hexdigest()[:32]

    async def form(request: Request) -> dict[str, str]:
        body = (await request.body()).decode("utf-8", errors="strict")
        fields = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
        if request.cookies.get(COOKIE) and not hmac.compare_digest(fields.get("csrf", ""), csrf_for(request)):
            raise Forbidden("The form expired or did not come from this app. Reload the page and try again.")
        return fields

    def render(request: Request, name: str, user: Principal | None = None, status_code: int = 200, **ctx):
        return templates.TemplateResponse(request, name, {"user": user, "csrf": csrf_for(request), **ctx},
                                          status_code=status_code)

    def read_conn() -> psycopg.Connection:
        return connect(dsn, autocommit=True)

    def latest_month(conn) -> date:
        row = conn.execute("SELECT max(sampled_at) FROM em_result WHERE NOT is_deleted").fetchone()
        when = row[0].astimezone(SITE_TZ) if row and row[0] else datetime.now(SITE_TZ)
        return when.date().replace(day=1)

    def parse_month(text: str) -> date:
        try:
            return datetime.strptime(text, "%Y-%m").date()
        except ValueError:
            raise Forbidden("Unknown month.") from None

    def write_error(exc: Exception) -> str:
        if isinstance(exc, psycopg.Error):
            if is_control_error(exc.sqlstate or ""):
                text = (exc.diag.message_primary or "refused by a control").removeprefix("part11: ")
                return f"Refused by the database: {text}."
            if (exc.sqlstate or "")[:2] in ("22", "23"):
                return "The value was refused by the database: " + (exc.diag.message_primary or "invalid value")
            if isinstance(exc, (psycopg.errors.SerializationFailure, psycopg.errors.DeadlockDetected,
                                psycopg.errors.LockNotAvailable)):
                return "The change clashed with another change at the same moment. Try again."
            raise exc
        return str(exc)

    @app.exception_handler(LoginRequired)
    async def _login(request: Request, exc: LoginRequired):
        response = RedirectResponse(f"/login?next={quote(request.url.path)}", status_code=303)
        response.delete_cookie(COOKIE)
        return response

    @app.exception_handler(Forbidden)
    async def _forbidden(request: Request, exc: Forbidden):
        try:
            user = current(request)
        except LoginRequired:
            user = None
        return render(request, "message.html", user, status_code=403, title="Not allowed", message=str(exc))

    @app.middleware("http")
    async def _headers(request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'none'; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    # ---------------------------------------------------------------- sign-in

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, next: str = "/"):
        return render(request, "login.html", accounts=idp.accounts, next=next, error=None)

    @app.post("/login")
    async def login(request: Request):
        fields = await form(request)
        target = fields.get("next", "/")
        if not target.startswith("/") or target.startswith("//"):
            target = "/"
        token = idp.authenticate(fields.get("username", ""), fields.get("password", ""))
        if token is None:
            return render(request, "login.html", accounts=idp.accounts, next=target, status_code=401,
                          error="The username or password is not correct.")
        response = RedirectResponse(target, status_code=303)
        response.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=secure_cookies,
                            max_age=8 * 3600)
        return response

    @app.post("/logout")
    async def logout(request: Request):
        await form(request)
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(COOKIE)
        return response

    # ---------------------------------------------------------------- trends

    @app.get("/", response_class=HTMLResponse)
    def home(request: Request):
        current(request)
        with read_conn() as conn:
            month = latest_month(conn)
        return RedirectResponse(f"/month/{month:%Y-%m}", status_code=303)

    @app.get("/month/{month_text}", response_class=HTMLResponse)
    def dashboard(request: Request, month_text: str):
        user = current(request)
        month = parse_month(month_text)
        start, end = summary.month_bounds(month)
        window_start = date(start.year - (start.month <= 2), (start.month - 3) % 12 + 1, 1)   # two months back
        with read_conn() as conn:
            readings = store.readings(conn)
            locs = store.locations(conn)
            has_review = store.review(conn, summary.review_id(month)) is not None
        report = summary.build(readings, month)
        charts = []
        for loc in locs:
            rows = [r for r in readings if r.location_id == loc["id"] and window_start <= r.sampled_at.date() <= end]
            charts.append({"loc": loc, "unit": store.UNITS[loc["sample_type"]], "svg": Markup(chart.location_chart(
                rows, window_start, end, loc["alert_level"], loc["action_limit"], store.UNITS[loc["sample_type"]]))})
        months = sorted({r.sampled_at.astimezone(SITE_TZ).date().replace(day=1) for r in readings})
        return render(request, "dashboard.html", user, month=month, months=months, report=report,
                      charts=charts, has_review=has_review, units=store.UNITS)

    # ---------------------------------------------------------------- results

    @app.get("/results/new", response_class=HTMLResponse)
    def new_result_page(request: Request):
        user = require(request, "Technician")
        with read_conn() as conn:
            locs = store.locations(conn)
        return render(request, "new_result.html", user, locations=locs, error=None, values={})

    @app.post("/results")
    async def new_result(request: Request):
        user = require(request, "Technician")
        fields = await form(request)
        with read_conn() as conn:
            locs = store.locations(conn)
        try:
            sampled_at = datetime.fromisoformat(fields.get("sampled_at", "")).replace(tzinfo=SITE_TZ)
            cfu = int(fields.get("cfu", ""))
            if sampled_at > datetime.now(SITE_TZ) + timedelta(minutes=5):
                raise ValueError("the sampling time is in the future")
            entry = store.NewResult(fields.get("location_id", ""), sampled_at, fields.get("sampled_by", "").strip(),
                                    cfu, fields.get("organism", "").strip() or None, fields.get("note", "").strip())
            with connect(dsn) as conn:
                [new_id] = store.add_results(conn, user, [entry])
        except (ValueError, AuditContextError, psycopg.Error) as exc:
            message = write_error(exc) if isinstance(exc, psycopg.Error) else f"Check the entry: {exc}"
            return render(request, "new_result.html", user, locations=locs, error=message, values=fields,
                          status_code=422)
        return RedirectResponse(f"/results/{new_id}", status_code=303)

    def result_page(request: Request, user: Principal, result_id: str, error: str | None = None,
                    notice: str | None = None, status_code: int = 200):
        with read_conn() as conn:
            row = store.result(conn, result_id)
            if row is None:
                raise Forbidden("No such result.")
            history = core_review.record_history(conn, "public.em_result", result_id)
        level = classify(row["cfu"], row["alert_level"], row["action_limit"])
        return render(request, "result.html", user, r=row, level=level, history=history, error=error,
                      notice=notice, unit=store.UNITS[row["sample_type"]],
                      can_correct=bool({"Technician", "Reviewer"} & user.roles), status_code=status_code)

    @app.get("/results/{result_id}", response_class=HTMLResponse)
    def show_result(request: Request, result_id: str):
        return result_page(request, current(request), result_id)

    @app.post("/results/{result_id}/correct")
    async def correct(request: Request, result_id: str):
        user = require(request, "Technician", "Reviewer")
        fields = await form(request)
        try:
            cfu = int(fields.get("cfu", ""))
            version = int(fields.get("version", ""))
            with connect(dsn) as conn:
                store.correct_result(conn, user, result_id, version, cfu,
                                     fields.get("organism", "").strip() or None, fields.get("reason", "").strip())
        except (ValueError, AuditContextError, store.StaleRecord, psycopg.Error) as exc:
            message = write_error(exc) if isinstance(exc, psycopg.Error) else str(exc)
            return result_page(request, user, result_id, error=message, status_code=422)
        return result_page(request, user, result_id, notice="Correction saved with your reason.")

    # ---------------------------------------------------------------- monthly review and signatures

    def review_page(request: Request, user: Principal, month: date, error: str | None = None,
                    notice: str | None = None, status_code: int = 200):
        rid = summary.review_id(month)
        with read_conn() as conn:
            record = store.review(conn, rid)
            signatures = record_signatures(conn, "public.em_review", rid) if record else []
            live = summary.build(store.readings(conn), month) if record is None else None
        meaning = next((MEANING_FOR_ROLE[r] for r in ("Approver", "Reviewer") if r in user.roles), None)
        if any(s.signer_actor == user.actor and s.meaning == meaning and s.applies_to_current for s in signatures):
            meaning = None   # already signed this version with that meaning
        return render(request, "review.html", user, month=month, rid=rid, record=record, signatures=signatures,
                      report=record["summary"] if record else live, meaning=meaning, error=error,
                      notice=notice, status_code=status_code)

    @app.get("/reviews/{month_text}", response_class=HTMLResponse)
    def show_review(request: Request, month_text: str):
        return review_page(request, current(request), parse_month(month_text))

    @app.post("/reviews/{month_text}")
    async def create_review(request: Request, month_text: str):
        user = require(request, "Reviewer")
        fields = await form(request)
        month = parse_month(month_text)
        start, end = summary.month_bounds(month)
        try:
            with connect(dsn) as conn:
                report = summary.build(store.readings(conn), month)
                conn.rollback()
                store.create_review(conn, user, summary.review_id(month), start, end, report,
                                    fields.get("conclusion", "").strip())
        except (AuditContextError, psycopg.Error) as exc:
            message = write_error(exc) if isinstance(exc, psycopg.Error) else str(exc)
            return review_page(request, user, month, error=message, status_code=422)
        return review_page(request, user, month, notice="Review record created. It can now be signed.")

    @app.post("/reviews/{month_text}/sign")
    async def sign(request: Request, month_text: str):
        user = require(request, "Reviewer", "Approver")
        fields = await form(request)
        month = parse_month(month_text)
        meaning = fields.get("meaning", "")
        # The password is checked again and a new token issued: this is the authentication the
        # signature rests on, so it must belong to the person who is signed in
        token = idp.authenticate(user.username, fields.get("password", ""))
        if token is None:
            return review_page(request, user, month, error="The password is not correct. Nothing was signed.",
                               status_code=401)
        signer = validator.validate(token)
        if signer.actor != user.actor:
            raise Forbidden("The signature must be made by the person who is signed in.")
        try:
            with connect(dsn) as conn:
                sign_record(conn, signer, "public.em_review", summary.review_id(month),
                            int(fields.get("version", "0")), meaning, comment=fields.get("comment", "").strip() or None)
        except (AuthorizationError, SignatureRejected, ReauthenticationRequired, RetryableError,
                AuditContextError, ValueError) as exc:
            return review_page(request, user, month, error=f"Not signed: {exc}", status_code=409)
        return review_page(request, user, month, notice="Signed.")

    # ---------------------------------------------------------------- verification

    @app.get("/verify", response_class=HTMLResponse)
    def verify(request: Request):
        user = require(request, "Reviewer", "Approver")
        with read_conn() as conn:
            checks = [
                ("Live records match the audit trail", [asdict(p) for p in core_review.verify_records(conn)]),
                ("Database controls are in place", [asdict(p) for p in core_review.verify_controls(conn)]),
                ("Audit trail hash chain (in the database)", [asdict(p) for p in verify_audit_chain(conn)]),
                ("Audit trail hash chain (recomputed independently in Python)",
                 [asdict(p) for p in verify_chain_independently(conn)]),
            ]
            entries = conn.execute("SELECT count(*) FROM part11.audit_log").fetchone()[0]
        return render(request, "verify.html", user, checks=checks, entries=entries,
                      ran_at=datetime.now(SITE_TZ))

    return app
