"""Authentication, sessions and authorization (Lecture 6).

Sessions live on the server:
- At sign-in the browser gets a cookie that holds only a long random token
  (secrets.token_urlsafe, 256 bits). The database stores the SHA-256 of that
  token, never the token itself.
- Every sign-in creates a brand-new token and deletes the old one, so a token
  planted before sign-in is useless (session fixation).
- A session ends after 30 minutes without activity or 8 hours in total, and
  logout deletes it from the database (real server-side logout).
- The cookie is Secure (HTTPS only), HttpOnly (JavaScript cannot read it) and
  SameSite=Lax (not sent on cross-site form posts). Its name starts with
  __Host-, which tells the browser: only from this exact host, over HTTPS.

Authorization: every protected page names the roles allowed to open it
(@role_required). The check runs on the server for every request.
"""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps

import pyotp
from flask import abort, current_app, g, redirect, request, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from . import crypto, passwords
from .db import execute, get_db, query
from .security_log import log_event

STAFF_ROLES = ("instructor", "admin")
TIME_FMT = "%Y-%m-%d %H:%M:%S"
LAST_SEEN_WRITE_SECONDS = 60   # write activity at most once a minute

# Lecture 6 and 8: rate limits per IP address (memory storage, localhost app).
limiter = Limiter(key_func=get_remote_address)


def now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def fmt(dt: datetime) -> str:
    return dt.strftime(TIME_FMT)


def parse(value: str) -> datetime:
    return datetime.strptime(value, TIME_FMT).replace(tzinfo=timezone.utc)


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def cookie_name() -> str:
    return current_app.config["AUTH_COOKIE_NAME"]


# ---------------------------------------------------------------- sessions

def start_session(user_id: int, stage: str, pending_secret: str | None = None) -> None:
    """Create a new session. Any session the browser had before is deleted first."""
    end_session(log=False)
    cfg = current_app.config
    token = secrets.token_urlsafe(32)
    t = now()
    lifetime = (timedelta(hours=cfg["SESSION_MAX_HOURS"]) if stage == "full"
                else timedelta(minutes=cfg["MFA_PENDING_MINUTES"]))
    execute(
        "INSERT INTO sessions (token_hash, user_id, stage, pending_secret, created_at, last_seen, expires_at, ip) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (_hash_token(token), user_id, stage, pending_secret, fmt(t), fmt(t), fmt(t + lifetime), request.remote_addr),
    )
    # Old sessions that already expired are cleaned up here, so the table stays small.
    execute("DELETE FROM sessions WHERE expires_at < ?", (fmt(t),))
    g.new_session_token = token
    g.session_hash = _hash_token(token)
    g.auth_stage = stage
    g.user_id = user_id


def end_session(log: bool = True) -> None:
    session_hash = g.pop("session_hash", None)
    if session_hash:
        execute("DELETE FROM sessions WHERE token_hash = ?", (session_hash,))
        if log:
            log_event("logout", "info")
        g.clear_session_cookie = True
    g.user = None
    g.auth_stage = None


def finish_sign_in(user) -> None:
    """The user passed every check: give them a full session (a new token again)."""
    start_session(user["id"], "full")
    execute("UPDATE users SET last_login_at = ? WHERE id = ?", (fmt(now()), user["id"]))
    log_event("login_success", "info", f"role={user['role']}", user_id=user["id"])


def load_session() -> None:
    """Runs before every request: who is this browser, if anyone?"""
    # Start every request from a clean state. Nothing from an earlier request,
    # least of all a new session token, may leak into this response.
    g.user, g.user_id, g.auth_stage, g.session_hash = None, None, None, None
    for leftover in ("new_session_token", "clear_session_cookie", "session_expired", "new_csrf_seed"):
        g.pop(leftover, None)
    token = request.cookies.get(cookie_name())
    if not token or len(token) > 100:
        return
    token_hash = _hash_token(token)
    row = query(
        "SELECT s.stage, s.last_seen, s.expires_at, s.pending_secret, u.* FROM sessions s "
        "JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        (token_hash,), one=True,
    )
    if row is None:
        g.clear_session_cookie = True
        return
    t = now()
    idle_limit = timedelta(minutes=current_app.config["SESSION_IDLE_MINUTES"])
    expired = parse(row["expires_at"]) <= t or (row["stage"] == "full" and t - parse(row["last_seen"]) > idle_limit)
    if expired or not row["is_active"]:
        execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        g.clear_session_cookie = True
        g.session_expired = True
        log_event("session_expired", "info", user_id=row["id"])
        return
    if (t - parse(row["last_seen"])).total_seconds() >= LAST_SEEN_WRITE_SECONDS:
        execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (fmt(t), token_hash))
    g.session_hash = token_hash
    g.auth_stage = row["stage"]
    g.user_id = row["id"]
    g.user = row


def update_cookie(response):
    """Runs after every request: set, refresh or delete the session cookie."""
    cfg = current_app.config
    token = g.get("new_session_token")
    if token:
        max_age = (cfg["SESSION_MAX_HOURS"] * 3600 if g.get("auth_stage") == "full"
                   else cfg["MFA_PENDING_MINUTES"] * 60)
        response.set_cookie(cookie_name(), token, max_age=max_age, path="/",
                            secure=cfg["SESSION_COOKIE_SECURE"], httponly=True, samesite="Lax")
    elif g.get("clear_session_cookie"):
        response.delete_cookie(cookie_name(), path="/", secure=cfg["SESSION_COOKIE_SECURE"],
                               httponly=True, samesite="Lax")
    # Pages for a signed-in user are never stored by the browser or a proxy:
    # after logout, the Back button cannot show them again.
    if g.get("user") is not None or token:
        response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------- authorization

def signed_in() -> bool:
    return g.get("user") is not None and g.get("auth_stage") == "full"


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not signed_in():
            return redirect(url_for("auth.login", m="expired" if g.get("session_expired") else "signin"))
        return view(*args, **kwargs)
    return wrapper


def role_required(*roles):
    """Server-side RBAC: only these roles may open the page. Others get 403."""
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapper(*args, **kwargs):
            if g.user["role"] not in roles:
                log_event("access_denied", "warning",
                          f"role={g.user['role']} tried {request.path[:100]}")
                abort(403)
            return view(*args, **kwargs)
        return wrapper
    return decorator


def dashboard_url(role: str) -> str:
    return url_for({"student": "dashboard.student", "instructor": "dashboard.instructor",
                    "admin": "dashboard.admin"}[role])


# ---------------------------------------------------------------- brute force

def throttle_key_for(user, identifier: str) -> str:
    """Count failures per real account, or per name typed in if no account exists."""
    return f"user:{user['id']}" if user else f"name:{identifier}"[:100]


def locked_minutes(key: str) -> int:
    row = query("SELECT locked_until FROM login_throttle WHERE key = ?", (key,), one=True)
    if row and row["locked_until"]:
        remaining = parse(row["locked_until"]) - now()
        if remaining.total_seconds() > 0:
            return max(1, int(remaining.total_seconds() // 60) + 1)
    return 0


def record_failure(key: str) -> bool:
    """Count one failure. Returns True if this failure locks the account."""
    cfg = current_app.config
    conn = get_db()
    conn.execute(
        "INSERT INTO login_throttle (key, failures) VALUES (?, 1) "
        "ON CONFLICT(key) DO UPDATE SET failures = MIN(failures + 1, 1000)",
        (key,),
    )
    failures = conn.execute("SELECT failures FROM login_throttle WHERE key = ?", (key,)).fetchone()[0]
    locked = failures >= cfg["LOCKOUT_THRESHOLD"]
    if locked:
        until = now() + timedelta(minutes=cfg["LOCKOUT_MINUTES"])
        conn.execute("UPDATE login_throttle SET failures = 0, locked_until = ? WHERE key = ?", (fmt(until), key))
    conn.commit()
    return locked


def clear_failures(key: str) -> None:
    execute("DELETE FROM login_throttle WHERE key = ?", (key,))


def require_staff_reauthentication() -> None:
    """Require the current staff password for sensitive actions."""

    if not signed_in() or g.user["role"] not in STAFF_ROLES:
        abort(403)

    key = f"reauth:{g.user_id}"

    if locked_minutes(key):
        abort(429)

    password = request.form.get("reauth_password", "")

    if not passwords.verify_password(
        password, g.user["password_hash"]
    ):
        locked = record_failure(key)

        log_event(
            "reauth_failed",
            "warning",
            "Sensitive action refused"
        )

        if locked:
            abort(429)

        abort(403)

    clear_failures(key)

    log_event(
        "reauth_success",
        "info",
        "Staff identity confirmed"
    )

# ---------------------------------------------------------------- two-step verification (TOTP)

def totp_purpose(user_id: int) -> str:
    return f"totp:user:{user_id}"


def new_totp_secret() -> str:
    return pyotp.random_base32()   # 160 random bits, the size authenticator apps expect


def check_totp(secret: str, code: str, last_step: int) -> int | None:
    """Accept the current 30-second code, or the one just before or after
    (phone clocks drift). A code that was already used is refused (replay).
    Returns the accepted time step, or None."""
    totp = pyotp.TOTP(secret)
    current = int(now().timestamp()) // 30
    for step in (current - 1, current, current + 1):
        if step > last_step and secrets.compare_digest(totp.at(step * 30), code):
            return step
    return None


def provisioning_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name="eXamina")


def encrypt_totp(secret: str, user_id: int) -> str:
    return crypto.encrypt(secret, totp_purpose(user_id))


def decrypt_totp(value: str, user_id: int) -> str:
    return crypto.decrypt(value, totp_purpose(user_id))
