"""Flask web UI for analysts and reviewers."""

from __future__ import annotations

import hmac
import os
import secrets
import time
from collections import defaultdict
from functools import wraps
from pathlib import Path
from typing import Optional

from flask import (Flask, Response, abort, flash, g, redirect, render_template, request,
                   session, url_for)
from pydantic import ValidationError

from .. import catalog
from ..redaction import redact_text
from ..models import AssessmentState, Disposition, Severity
from ..report import build_assessment, remediation_plan, to_json, to_markdown
from ..security import AuditLog, EncryptedStore, User, UserDirectory
from ..workflow import PermissionDenied, ReviewService, WorkflowError, published_view

SAMPLES_DIR = Path(__file__).resolve().parents[2] / "samples"
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 300


def create_app(config: Optional[dict] = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("VG_SECRET_KEY") or secrets.token_hex(32),
        DATA_DIR=os.environ.get("VG_DATA_DIR", "instance"),
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,  # 1 MB uploads
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=os.environ.get("VG_COOKIE_SECURE", "0") == "1",
        PERMANENT_SESSION_LIFETIME=60 * 60 * 8,
        USE_AI=os.environ.get("VG_DISABLE_AI") != "1",
        LLM_CLIENT=None,  # tests can inject a fake client
        AS_OF=None,
    )
    if config:
        app.config.update(config)

    store = EncryptedStore(app.config["DATA_DIR"])
    audit = AuditLog(Path(app.config["DATA_DIR"]) / "audit.log")
    users = app.config.get("USERS") or UserDirectory.demo()
    svc = ReviewService(store, audit)
    failed: dict[str, list[float]] = defaultdict(list)

    # ------------------------------------------------------------------ helpers
    def current_user() -> Optional[User]:
        u = session.get("user")
        return users.get(u) if u else None

    def login_required(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            if not g.user:
                return redirect(url_for("login", next=request.path))
            return fn(*a, **kw)
        return wrapper

    def load_visible(aid: str):
        a = store.load(aid) if aid.isalnum() else None
        if not a:
            abort(404)
        if a.state != AssessmentState.PUBLISHED and not g.user.can("view_drafts"):
            abort(404)  # do not reveal existence of drafts to viewers
        return a

    @app.before_request
    def before():
        g.user = current_user()
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        if request.method == "POST":
            token = request.form.get("csrf", "")
            if not hmac.compare_digest(token, session["csrf"]):
                abort(400, "CSRF token missing or invalid")

    @app.after_request
    def headers(resp: Response):
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self'; script-src 'self'; "
                                                   "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.context_processor
    def inject():
        return {"user": g.get("user"), "csrf": session.get("csrf"), "annex": catalog.ANNEX_A,
                "Severity": Severity, "Disposition": Disposition, "State": AssessmentState}

    @app.template_filter("sevclass")
    def sevclass(v) -> str:
        return "sev-" + str(getattr(v, "value", v)).lower()

    @app.template_filter("redact")
    def redact(v) -> str:
        return redact_text(v or "")

    def fail(exc: Exception):
        flash(str(exc), "error")

    # ------------------------------------------------------------------ auth
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()
            now = time.time()
            failed[username] = [t for t in failed[username] if now - t < LOCKOUT_SECONDS]
            if len(failed[username]) >= MAX_FAILED_LOGINS:
                audit.record(username or "?", "auth.locked_out")
                flash("Too many failed attempts. Try again in a few minutes.", "error")
                return render_template("login.html"), 429
            u = users.authenticate(username, request.form.get("password", ""))
            if not u:
                failed[username].append(now)
                audit.record(username or "?", "auth.failed")
                flash("Invalid username or password.", "error")
                return render_template("login.html"), 401
            failed.pop(username, None)
            session.clear()
            session["user"] = u.username
            session["csrf"] = secrets.token_urlsafe(32)
            session.permanent = True
            audit.record(u.username, "auth.login")
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("dashboard"))
        return render_template("login.html")

    @app.post("/logout")
    def logout():
        if g.user:
            audit.record(g.user.username, "auth.logout")
        session.clear()
        return redirect(url_for("login"))

    # ------------------------------------------------------------------ pages
    @app.get("/")
    @login_required
    def dashboard():
        items = [a for a in store.all() if a.state == AssessmentState.PUBLISHED or g.user.can("view_drafts")]
        items.sort(key=lambda a: a.created_at, reverse=True)
        return render_template("dashboard.html", items=items)

    @app.route("/assess/new", methods=["GET", "POST"])
    @login_required
    def new_assessment():
        if not g.user.can("create"):
            abort(403)
        samples = sorted(p.stem for p in SAMPLES_DIR.glob("*.json"))
        if request.method == "POST":
            raw = None
            upload = request.files.get("file")
            if upload and upload.filename:
                if not upload.filename.lower().endswith(".json"):
                    flash("Upload a .json questionnaire.", "error")
                    return render_template("new.html", samples=samples), 400
                raw = upload.read()
            elif request.form.get("sample") in samples:
                raw = (SAMPLES_DIR / f"{request.form['sample']}.json").read_bytes()
            if not raw:
                flash("Choose a sample or upload a questionnaire.", "error")
                return render_template("new.html", samples=samples), 400
            use_ai = app.config["USE_AI"] and request.form.get("use_ai") == "on"
            try:
                a = build_assessment(raw, created_by=g.user.username, use_ai=use_ai,
                                     client=app.config["LLM_CLIENT"], as_of=app.config["AS_OF"])
            except ValidationError as exc:
                errs = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()[:5])
                flash(f"Questionnaire failed validation: {errs}", "error")
                return render_template("new.html", samples=samples), 400
            svc.create(a, g.user)
            flash(f"Draft assessment created ({len(a.findings)} findings). AI: {a.engine.get('ai')}.", "ok")
            return redirect(url_for("view", aid=a.id))
        return render_template("new.html", samples=samples, ai_available=app.config["USE_AI"])

    @app.get("/a/<aid>")
    @login_required
    def view(aid):
        a = load_visible(aid)
        pending = sum(1 for f in a.findings if f.disposition == Disposition.PENDING)
        pending_ai = sum(1 for f in a.findings if f.disposition == Disposition.PENDING and f.source == "ai")
        themes: dict[str, list] = defaultdict(list)
        for c in a.iso_mapping:
            themes[c.theme].append(c)
        counts = defaultdict(int)
        for f in a.findings:
            if f.disposition != Disposition.DISMISSED:
                counts[f.severity.value] += 1
        return render_template("assessment.html", a=a, pending=pending, pending_ai=pending_ai,
                               themes=themes, counts=counts, plan=remediation_plan(published_view(a)))

    # ------------------------------------------------------------------ workflow actions
    def action(fn):
        @wraps(fn)
        def wrapper(aid, *args, **kw):
            a = load_visible(aid)
            try:
                fn(a, *args, **kw)
            except (WorkflowError, PermissionDenied) as exc:
                fail(exc)
            return redirect(url_for("view", aid=a.id) + request.form.get("anchor", ""))
        wrapper.__name__ = fn.__name__
        return login_required(wrapper)

    @app.post("/a/<aid>/submit")
    @action
    def submit(a):
        svc.submit(a, g.user, request.form.get("note"))
        flash("Submitted for human review.", "ok")

    @app.post("/a/<aid>/finding/<fid>")
    @action
    def disposition(a, fid):
        try:
            disp = Disposition(request.form.get("disposition", ""))
        except ValueError:
            raise WorkflowError("choose a disposition")
        sev = request.form.get("severity") or None
        svc.disposition(a, fid, g.user, disp, request.form.get("note"),
                        Severity(sev) if sev else None, request.form.get("action"))

    @app.post("/a/<aid>/accept-rules")
    @action
    def accept_rules(a):
        n = svc.accept_remaining_rules_findings(a, g.user)
        flash(f"Accepted {n} rules-engine findings. AI-identified findings still need individual review.", "ok")

    @app.post("/a/<aid>/request-changes")
    @action
    def request_changes(a):
        svc.request_changes(a, g.user, request.form.get("note", ""))
        flash("Returned to analyst.", "ok")

    @app.post("/a/<aid>/approve")
    @action
    def approve(a):
        svc.approve(a, g.user, request.form.get("note"))
        flash("Approved. Publish when ready.", "ok")

    @app.post("/a/<aid>/publish")
    @action
    def publish(a):
        if request.form.get("confirm") != "yes":
            raise WorkflowError("tick the confirmation box to publish")
        svc.publish(a, g.user)
        flash("Published. The report is now frozen and its SHA-256 hash recorded.", "ok")

    @app.post("/a/<aid>/revise")
    @login_required
    def revise(aid):
        a = load_visible(aid)
        try:
            b = svc.new_revision(a, g.user)
        except (WorkflowError, PermissionDenied) as exc:
            fail(exc)
            return redirect(url_for("view", aid=a.id))
        return redirect(url_for("view", aid=b.id))

    # ------------------------------------------------------------------ exports
    @app.get("/a/<aid>/report.<fmt>")
    @login_required
    def export(aid, fmt):
        a = load_visible(aid)
        audit.record(g.user.username, "report.exported", a.id, f"format={fmt} state={a.state.value}")
        safe = "".join(c for c in a.vendor_name if c.isalnum() or c in "-_") or "vendor"
        suffix = "" if a.state == AssessmentState.PUBLISHED else "-DRAFT"
        if fmt == "md":
            return Response(to_markdown(a), mimetype="text/markdown",
                            headers={"Content-Disposition": f'attachment; filename="{safe}-assessment{suffix}.md"'})
        if fmt == "json":
            return Response(to_json(a), mimetype="application/json",
                            headers={"Content-Disposition": f'attachment; filename="{safe}-assessment{suffix}.json"'})
        if fmt == "html":
            return render_template("report.html", a=a, v=published_view(a), plan=remediation_plan(published_view(a)))
        abort(404)

    @app.get("/audit")
    @login_required
    def audit_view():
        if not g.user.can("view_audit"):
            abort(403)
        ok, bad = audit.verify()
        return render_template("audit.html", entries=list(reversed(audit.entries()))[:500], ok=ok, bad=bad)

    @app.errorhandler(413)
    def too_large(_):
        flash("File too large (max 1 MB).", "error")
        return redirect(url_for("new_assessment"))

    return app
