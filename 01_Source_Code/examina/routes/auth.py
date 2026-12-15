"""Sign-up, sign-in, two-step verification and sign-out (Lectures 3 and 6)."""
import io

import qrcode
import qrcode.image.svg
from flask import Blueprint, current_app, g, redirect, render_template, request, url_for

from .. import auth, passwords, validation
from ..crypto import DecryptionError
from ..db import execute, get_db, query
from ..security_log import log_event
from ..validation import ValidationError

bp = Blueprint("auth", __name__)

GENERIC_LOGIN_ERROR = "The university ID, email or password is not correct."
LOCKED_ERROR = ("Too many failed attempts. Sign-in for this account is paused for {m} minutes. "
                "The attempts were recorded.")
# Messages chosen by a fixed key, so nothing typed into the URL is ever shown on the page.
NOTICES = {
    "signed_out": "You are signed out. Your session was deleted on the server.",
    "expired": "Your session ended after a period of inactivity. Please sign in again.",
    "signin": "Please sign in to continue.",
    "mfa_timeout": "The two-step verification took too long. Please sign in again.",
}


def _login_limit():
    return current_app.config["LOGIN_RATE_LIMIT"]


def _signup_limit():
    return current_app.config["SIGNUP_RATE_LIMIT"]


# ---------------------------------------------------------------- sign-up

@bp.route("/signup", methods=["GET", "POST"])
@auth.limiter.limit(_signup_limit, methods=["POST"])
def signup():
    if auth.signed_in():
        return redirect(auth.dashboard_url(g.user["role"]))
    if request.method == "GET":
        return render_template("auth/signup.html", form={}, errors=[])

    form = request.form
    errors, clean = [], {}
    for field, check in (("university_id", validation.university_id), ("full_name", validation.full_name),
                         ("email", validation.email)):
        try:
            clean[field] = check(form.get(field))
        except ValidationError as exc:
            errors.append(str(exc))
    if form.get("agree") != "yes":
        errors.append("Please accept the exam integrity rules.")
    if not errors:
        try:
            passwords.check_policy(form.get("password"), name=clean["full_name"], email=clean["email"],
                                   university_id=clean["university_id"])
        except ValidationError as exc:
            errors.append(str(exc))

    # Lecture 8 (mass assignment): the form has no role field. If someone adds
    # one by hand, it is ignored and the attempt is logged.
    if "role" in form or "is_admin" in form:
        log_event("signup_role_tampering", "warning", "signup form carried a role field; ignored")

    if not errors:
        exists = query("SELECT 1 FROM users WHERE email = ? OR university_id = ?",
                       (clean["email"], clean["university_id"]), one=True)
        if exists:
            errors.append("This account could not be created. If you already have one, sign in instead.")
            log_event("signup_rejected", "info", "email or university ID already registered")

    if errors:
        log_event("signup_rejected", "info", f"{len(errors)} validation error(s)")
        safe_form = {k: form.get(k, "")[:80] for k in ("university_id", "full_name", "email")}
        return render_template("auth/signup.html", form=safe_form, errors=errors), 400

    conn = get_db()
    user_id = conn.execute(
        "INSERT INTO users (university_id, full_name, email, password_hash, role) VALUES (?, ?, ?, ?, 'student')",
        (clean["university_id"], clean["full_name"], clean["email"], passwords.hash_password(form["password"])),
    ).lastrowid
    # Demo enrolment: new students join every course offered this term.
    conn.execute("INSERT INTO enrollments (student_id, course_id) SELECT ?, id FROM courses", (user_id,))
    conn.commit()
    log_event("signup_success", "info", "student account created", user_id=user_id)
    user = query("SELECT * FROM users WHERE id = ?", (user_id,), one=True)
    auth.finish_sign_in(user)
    return redirect(auth.dashboard_url("student"))


# ---------------------------------------------------------------- sign-in

def _render_login(error=None, status=200, identifier=""):
    notice = NOTICES.get(request.args.get("m", ""))
    return render_template("auth/login.html", error=error, notice=notice, identifier=identifier[:64]), status


@bp.route("/login", methods=["GET", "POST"])
@auth.limiter.limit(_login_limit, methods=["POST"])
def login():
    if auth.signed_in():
        return redirect(auth.dashboard_url(g.user["role"]))
    if request.method == "GET":
        return _render_login()

    raw_identifier = request.form.get("identifier", "")
    password = request.form.get("password", "")
    try:
        kind, identifier = validation.login_identifier(raw_identifier)
    except ValidationError:
        passwords.verify_password(password, None)   # same work as a real check
        log_event("login_failed", "warning", "identifier in an invalid format")
        return _render_login(GENERIC_LOGIN_ERROR, 401)

    if kind == "email":
        user = query("SELECT * FROM users WHERE email = ?", (identifier,), one=True)
    else:
        user = query("SELECT * FROM users WHERE university_id = ?", (identifier,), one=True)

    key = auth.throttle_key_for(user, identifier)
    minutes = auth.locked_minutes(key)
    if minutes:
        passwords.verify_password(password, None)
        log_event("login_blocked_locked", "warning", "attempt during lockout",
                  user_id=user["id"] if user else None)
        return _render_login(LOCKED_ERROR.format(m=minutes), 429, raw_identifier)

    ok = passwords.verify_password(password, user["password_hash"] if user else None)
    if not ok or not user["is_active"]:
        now_locked = auth.record_failure(key)
        log_event("login_failed", "warning", "wrong password" if user else "no such account",
                  user_id=user["id"] if user else None)
        if now_locked:
            log_event("account_locked", "critical",
                      f"{current_app.config['LOCKOUT_THRESHOLD']} failures, locked "
                      f"{current_app.config['LOCKOUT_MINUTES']} min",
                      user_id=user["id"] if user else None)
            return _render_login(LOCKED_ERROR.format(m=current_app.config["LOCKOUT_MINUTES"]), 429,
                                 raw_identifier)
        return _render_login(GENERIC_LOGIN_ERROR, 401, raw_identifier)

    auth.clear_failures(key)
    if user["role"] in auth.STAFF_ROLES:
        # The password was right, but staff must also pass two-step verification.
        if user["mfa_enabled"]:
            auth.start_session(user["id"], "mfa")
            return redirect(url_for("auth.mfa"))
        secret = auth.new_totp_secret()
        auth.start_session(user["id"], "mfa_setup", pending_secret=auth.encrypt_totp(secret, user["id"]))
        log_event("mfa_setup_started", "info", user_id=user["id"])
        return redirect(url_for("auth.mfa_setup"))

    auth.finish_sign_in(user)
    return redirect(auth.dashboard_url(user["role"]))


# ---------------------------------------------------------------- two-step verification

def _pending(stage: str):
    """The browser must be half-way through sign-in, at this exact stage."""
    if g.get("user") is None or g.get("auth_stage") != stage:
        return None
    return g.user


def _mfa_failure(user, template: str, **ctx):
    key = auth.throttle_key_for(user, "")
    log_event("mfa_failed", "warning", user_id=user["id"])
    if auth.record_failure(key):
        log_event("account_locked", "critical", "too many wrong 2FA codes", user_id=user["id"])
        auth.end_session(log=False)
        return _render_login(LOCKED_ERROR.format(m=current_app.config["LOCKOUT_MINUTES"]), 429)
    return render_template(template, error="That code is not correct or was already used.", **ctx), 401


@bp.route("/mfa", methods=["GET", "POST"])
@auth.limiter.limit(_login_limit, methods=["POST"])
def mfa():
    user = _pending("mfa")
    if user is None:
        return redirect(url_for("auth.login", m="mfa_timeout"))
    if request.method == "GET":
        return render_template("auth/mfa.html", error=None)
    try:
        code = validation.totp_code(request.form.get("code"))
        secret = auth.decrypt_totp(user["totp_secret"], user["id"])
    except ValidationError as exc:
        return render_template("auth/mfa.html", error=str(exc)), 400
    except DecryptionError:
        log_event("mfa_secret_unreadable", "critical", "stored 2FA secret failed to decrypt", user_id=user["id"])
        auth.end_session(log=False)
        return _render_login("Two-step verification is not available for this account. Contact the admin.", 403)

    step = auth.check_totp(secret, code, user["totp_last_step"])
    if step is None:
        return _mfa_failure(user, "auth/mfa.html")
    execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, user["id"]))
    auth.clear_failures(auth.throttle_key_for(user, ""))
    auth.finish_sign_in(user)      # a new session token again, now at full access
    return redirect(auth.dashboard_url(user["role"]))


def _setup_context(user):
    secret = auth.decrypt_totp(user["pending_secret"], user["id"])
    grouped = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
    return secret, {"manual_key": grouped}


@bp.route("/mfa/setup", methods=["GET", "POST"])
@auth.limiter.limit(_login_limit, methods=["POST"])
def mfa_setup():
    user = _pending("mfa_setup")
    if user is None:
        return redirect(url_for("auth.login", m="mfa_timeout"))
    secret, ctx = _setup_context(user)
    if request.method == "GET":
        return render_template("auth/mfa_setup.html", error=None, **ctx)
    try:
        code = validation.totp_code(request.form.get("code"))
    except ValidationError as exc:
        return render_template("auth/mfa_setup.html", error=str(exc), **ctx), 400
    step = auth.check_totp(secret, code, 0)
    if step is None:
        return _mfa_failure(user, "auth/mfa_setup.html", **ctx)
    execute("UPDATE users SET totp_secret = ?, mfa_enabled = 1, totp_last_step = ? WHERE id = ?",
            (auth.encrypt_totp(secret, user["id"]), step, user["id"]))
    log_event("mfa_enrolled", "info", "authenticator app linked", user_id=user["id"])
    auth.finish_sign_in(user)
    return redirect(auth.dashboard_url(user["role"]))


@bp.get("/mfa/setup/qr.svg")
def mfa_qr():
    user = _pending("mfa_setup")
    if user is None:
        return redirect(url_for("auth.login", m="mfa_timeout"))
    secret, _ = _setup_context(user)
    image = qrcode.make(auth.provisioning_uri(secret, user["email"]),
                        image_factory=qrcode.image.svg.SvgPathImage, box_size=12, border=2)
    buf = io.BytesIO()
    image.save(buf)
    return buf.getvalue(), 200, {"Content-Type": "image/svg+xml", "Cache-Control": "no-store",
                                 "X-Content-Type-Options": "nosniff"}


# ---------------------------------------------------------------- sign-out

@bp.post("/logout")
def logout():
    auth.end_session()
    return redirect(url_for("auth.login", m="signed_out"))
