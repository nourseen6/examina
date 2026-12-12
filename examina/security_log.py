"""Security event log.

Every security-relevant event is written to the security_log table: who, what,
when, from which IP. Admins read it from their dashboard (Step 3).
The log only grows: there is no route that edits or deletes entries
(Lecture 1: accountability and auditing; Lecture 9: monitoring).
"""
from flask import current_app, g, has_request_context, request

from .db import get_db

SEVERITIES = ("info", "warning", "critical")
MAX_DETAIL = 500  # Lecture 4: bounded length, a huge payload cannot bloat the log.


def log_event(event: str, severity: str = "info", detail: str = "", user_id: int | None = None) -> None:
    if severity not in SEVERITIES:
        severity = "warning"
    if user_id is None:
        user_id = getattr(g, "user_id", None)
    ip = request.remote_addr if has_request_context() else None
    try:
        conn = get_db()
        conn.execute(
            "INSERT INTO security_log (event, severity, user_id, ip, detail) VALUES (?, ?, ?, ?, ?)",
            (event[:60], severity, user_id, ip, (detail or "")[:MAX_DETAIL]),
        )
        conn.commit()
    except Exception:  # The log must never break the request it describes.
        current_app.logger.exception("Could not write security event %s", event)
