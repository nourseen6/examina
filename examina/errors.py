"""Safe error handling (Lecture 3: secure exception handling, fail-safe design).

The user sees a short message and a reference ID.
The full details (stack trace, SQL error) go only to the server log file,
under the same reference ID, so we can find them without showing them.
"""
import secrets

from flask import Flask, current_app, render_template
from werkzeug.exceptions import HTTPException

from .security_log import log_event

MESSAGES = {
    400: ("Bad request", "Something in that request was not valid, so it was refused."),
    401: ("Sign in needed", "Please sign in to continue."),
    403: ("Not allowed", "Your account is not allowed to open this page."),
    404: ("Page not found", "We couldn't find that page."),
    405: ("Not allowed", "That action is not allowed here."),
    413: ("Too large", "That upload or request is larger than eXamina accepts."),
    429: ("Slow down", "Too many attempts. Please wait a moment and try again."),
    500: ("Something went wrong", "eXamina hit an unexpected problem. Nothing was shown to anyone else."),
}

# These codes can mean an attack (probing, oversized payloads, forbidden access).
LOGGED_CODES = {400: "warning", 403: "warning", 405: "info", 413: "warning", 429: "warning"}


def _render(code: int, ref: str):
    title, message = MESSAGES.get(code, MESSAGES[500])
    return render_template("error.html", code=code, title=title, message=message, ref=ref), code


def init_app(app: Flask) -> None:
    @app.errorhandler(HTTPException)
    def handle_http_error(exc: HTTPException):
        ref = secrets.token_hex(3).upper()
        code = exc.code or 500
        if code in LOGGED_CODES:
            log_event(f"http_{code}", LOGGED_CODES[code], f"ref={ref} {exc.name}")
        return _render(code, ref)

    @app.errorhandler(Exception)
    def handle_unexpected(exc: Exception):
        ref = secrets.token_hex(3).upper()
        # Details stay on the server only.
        current_app.logger.exception("Unhandled error ref=%s", ref)
        log_event("server_error", "critical", f"ref={ref} {type(exc).__name__}")
        return _render(500, ref)
