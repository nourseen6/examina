"""Browser-side defenses (Step 5, Lecture 8): CSRF tokens and security headers.

CSRF (Cross-Site Request Forgery)
---------------------------------
Another site can make the student's browser send a POST to eXamina, and the
browser attaches the eXamina cookie by itself. SameSite=Lax already blocks most
of this; the token is the second wall.

Every state-changing request (POST, PUT, PATCH, DELETE) must carry a token
that the other site cannot know:

    token = HMAC(SECRET_KEY, "csrf" | random value in our own cookie | current session)

- The random value lives in a __Host- cookie that is HttpOnly and SameSite=Strict.
- The token is bound to the session, so it changes at every sign-in (it is
  useless after logout, and a token from before sign-in cannot be reused).
- Forms send it as a hidden field; the JavaScript sends it as X-CSRF-Token.
- A missing or wrong token: 400 and a "csrf_rejected" log entry.

Security headers
----------------
Added to every response. The Content-Security-Policy allows scripts, styles,
fonts and images from eXamina itself only, with no inline scripts at all. So
even if an XSS bug slipped in, an injected <script> would not run.
"""
import hashlib
import hmac
import secrets

from flask import abort, current_app, g, request

from .security_log import log_event

CSRF_COOKIE = "__Host-examina_csrf"
CSRF_FIELD = "csrf_token"
CSRF_HEADER = "X-CSRF-Token"
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])

HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",     # found by ZAP in the after scan (R9)
}


def token_for(seed: str, session_hash: str | None) -> str:
    key = current_app.config["SECRET_KEY"].encode()
    return hmac.new(key, f"csrf|{seed}|{session_hash or ''}".encode(), hashlib.sha256).hexdigest()


def csrf_token() -> str:
    """Used by templates: {{ csrf_token() }}. Error pages can render before
    check_csrf ran, so a seed is made here if needed."""
    if "csrf_seed" not in g:
        g.csrf_seed, g.new_csrf_seed = secrets.token_urlsafe(32), True
    return token_for(g.csrf_seed, g.get("session_hash"))


def check_csrf() -> None:
    """Runs before every request, after the session is loaded."""
    g.pop("new_csrf_seed", None)
    seed = request.cookies.get(CSRF_COOKIE, "")
    if len(seed) != 43:                                 # token_urlsafe(32) is 43 characters
        seed = secrets.token_urlsafe(32)
        g.new_csrf_seed = True
    g.csrf_seed = seed
    if request.method not in UNSAFE_METHODS:
        return
    sent = request.headers.get(CSRF_HEADER) or request.form.get(CSRF_FIELD, "")
    if g.get("new_csrf_seed") or not hmac.compare_digest(sent, token_for(seed, g.get("session_hash"))):
        log_event("csrf_rejected", "warning", f"{request.method} {request.path[:80]} without a valid token")
        abort(400)


HSTS = "max-age=31536000; includeSubDomains"


def add_headers(response):
    for name, value in HEADERS.items():
        response.headers.setdefault(name, value)      # a stricter header set by a view (downloads) wins
    # HSTS tells the browser: "this site is HTTPS only, with a valid certificate, for a year".
    # On localhost with our self-signed certificate that locks the browser out of its own
    # demo (no "continue anyway"). So it is sent on a real domain only.
    host = request.host
    host = host[: host.index("]") + 1] if host.startswith("[") else host.split(":")[0]
    if request.is_secure and host not in ("localhost", "127.0.0.1", "[::1]"):
        response.headers.setdefault("Strict-Transport-Security", HSTS)
    if g.get("new_csrf_seed"):
        response.set_cookie(CSRF_COOKIE, g.csrf_seed, secure=True, httponly=True, samesite="Strict", path="/")
    return response


def init_app(app) -> None:
    app.before_request(check_csrf)
    app.after_request(add_headers)
    app.jinja_env.globals["csrf_token"] = csrf_token
