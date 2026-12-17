"""
Automata-Based Secure OTP Authentication System - Flask entry point.

Run:  python app.py      then open http://127.0.0.1:5000
"""

from __future__ import annotations

import os
import secrets
import time
from functools import wraps

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from backend.auth_service import (
    AuthWorkflow,
    CredentialService,
    LoginThrottle,
    SessionStore,
)
from backend.automata import TRANSITIONS, Event, definition
from backend.otp_service import OTPService


def create_app(config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_NAME="otp_demo_session",
        OTP_TTL_SECONDS=60,
        OTP_MAX_ATTEMPTS=3,
        OTP_LENGTH=6,
        LOCKOUT_SECONDS=30,
        RESEND_COOLDOWN_SECONDS=10,
        CLOCK=time.time,
    )
    if config:
        app.config.update(config)

    clock = app.config["CLOCK"]
    otp_key = (app.config["SECRET_KEY"] + ":otp-hmac").encode()
    otp_service = OTPService(
        secret_key=otp_key,
        ttl_seconds=app.config["OTP_TTL_SECONDS"],
        max_attempts=app.config["OTP_MAX_ATTEMPTS"],
        length=app.config["OTP_LENGTH"],
        clock=clock,
    )
    credentials = CredentialService()
    throttle = LoginThrottle(clock=clock)
    store = SessionStore(clock=clock)
    app.extensions["otp_store"] = store

    # ------------------------------------------------------------------ helpers
    def csrf_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    def check_csrf() -> None:
        sent = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        expected = session.get("csrf", "")
        if not expected or not secrets.compare_digest(str(sent), expected):
            abort(403, description="Invalid or missing CSRF token.")

    def current_workflow() -> AuthWorkflow | None:
        if "wf" not in g:
            g.wf = store.get(session.get("sid"))
        return g.wf

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if current_workflow() is None:
                if request.path.startswith("/api/"):
                    return jsonify(ok=False, code="UNAUTHENTICATED",
                                   message="Session expired. Please log in again."), 401
                flash("Please log in to continue.", "warning")
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapped

    def api_response(result):
        wf = current_workflow()
        body = result.to_dict()
        body["state"] = wf.snapshot()
        return jsonify(body), result.http_status

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/") or request.endpoint in ("dashboard", "success"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    # ------------------------------------------------------------------ pages
    @app.get("/")
    def index():
        return redirect(url_for("dashboard" if current_workflow() else "login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            if current_workflow() is not None:
                return redirect(url_for("dashboard"))
            return render_template("login.html")

        check_csrf()
        client = request.remote_addr or "unknown"
        wait = throttle.retry_after(client)
        if wait:
            flash(f"Too many failed logins. Try again in {wait}s.", "error")
            return render_template("login.html"), 429

        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        if not username or not password:
            flash("Username and password are required.", "error")
            return render_template("login.html", username=username), 400
        if len(username) > 64 or len(password) > 128:
            flash("Invalid username or password.", "error")
            return render_template("login.html"), 400

        if not credentials.verify(username, password):
            throttle.record_failure(client)
            flash("Invalid username or password.", "error")
            return render_template("login.html", username=username), 401

        throttle.reset(client)
        store.delete(session.get("sid"))
        session.clear()  # new session id + new CSRF token: prevents session fixation
        workflow = AuthWorkflow(
            username,
            otp_service,
            clock=clock,
            lockout_seconds=app.config["LOCKOUT_SECONDS"],
            resend_cooldown=app.config["RESEND_COOLDOWN_SECONDS"],
        )
        session["sid"] = store.create(workflow)
        csrf_token()
        return redirect(url_for("dashboard"))

    @app.get("/dashboard")
    @login_required
    def dashboard():
        wf = current_workflow()
        return render_template("dashboard.html", username=wf.username,
                               profile=credentials.profile(wf.username))

    @app.get("/success")
    @login_required
    def success():
        wf = current_workflow()
        if not wf.is_authenticated:  # server-side gate: only the accepting state
            flash("Complete OTP verification to access the secure area.", "warning")
            return redirect(url_for("dashboard"))
        snap = wf.snapshot()
        return render_template("success.html", snap=snap, username=wf.username,
                               profile=credentials.profile(wf.username))

    @app.post("/logout")
    def logout():
        if "csrf" not in session:  # session already gone (expired or logged out)
            return redirect(url_for("login"))
        check_csrf()
        wf = current_workflow()
        if wf is not None:
            wf.logout()
        store.delete(session.get("sid"))
        session.clear()
        flash("You have been logged out securely.", "success")
        return redirect(url_for("login"))

    # ------------------------------------------------------------------ API
    @app.get("/api/fsm")
    @login_required
    def api_fsm():
        return jsonify(definition())

    @app.get("/api/fsm/check")
    @login_required
    def api_fsm_check():
        """Read-only: is δ(current_state, event) defined? Does not change state."""
        wf = current_workflow()
        name = request.args.get("event", "")
        try:
            event = Event(name)
        except ValueError:
            return jsonify(ok=False, message=f"'{name}' is not in the input alphabet Σ."), 400
        current = wf.fsm.state
        target = TRANSITIONS.get((current, event))
        return jsonify(
            ok=True,
            state=current.value,
            event=event.value,
            defined=target is not None,
            target=target.value if target else None,
        )

    @app.get("/api/state")
    @login_required
    def api_state():
        return api_response(current_workflow().sync())

    @app.post("/api/otp/generate")
    @login_required
    def api_generate():
        check_csrf()
        return api_response(current_workflow().generate())

    @app.post("/api/otp/resend")
    @login_required
    def api_resend():
        check_csrf()
        return api_response(current_workflow().resend())

    @app.post("/api/otp/new-challenge")
    @login_required
    def api_new_challenge():
        check_csrf()
        return api_response(current_workflow().new_challenge())

    @app.post("/api/otp/enter")
    @login_required
    def api_enter():
        check_csrf()
        return api_response(current_workflow().enter())

    @app.post("/api/otp/verify")
    @login_required
    def api_verify():
        check_csrf()
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(ok=False, code="BAD_REQUEST",
                           message="Request body must be JSON."), 400
        return api_response(current_workflow().verify(data.get("otp")))

    # ------------------------------------------------------------------ errors
    def error_response(code: int, title: str, message: str):
        if request.path.startswith("/api/"):
            return jsonify(ok=False, code=title.upper().replace(" ", "_"), message=message), code
        return render_template("error.html", code=code, title=title, message=message), code

    @app.errorhandler(400)
    def bad_request(e):
        return error_response(400, "Bad request", getattr(e, "description", "Bad request."))

    @app.errorhandler(403)
    def forbidden(e):
        return error_response(403, "Forbidden", getattr(e, "description", "Forbidden."))

    @app.errorhandler(404)
    def not_found(e):
        return error_response(404, "Not found", "The requested page does not exist.")

    @app.errorhandler(405)
    def not_allowed(e):
        return error_response(405, "Method not allowed", "This action is not allowed here.")

    @app.errorhandler(500)
    def server_error(e):
        return error_response(500, "Server error", "Something went wrong on the server. Please try again.")

    return app


app = create_app()

if __name__ == "__main__":
    debug = os.environ.get("FLASK_DEBUG") == "1"
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=debug)
