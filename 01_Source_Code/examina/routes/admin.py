"""Admin: user management and search (Lectures 3, 6 and 8).

Search text always goes to SQL as a parameter. The LIKE wildcards % and _ are
escaped too, so typing "%" cannot turn a search into "show me everything".
Results are capped at 50 (Lecture 9: bounded work per request).
"""
from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from .. import validation
from ..auth import role_required, require_staff_reauthentication, limiter
from ..db import execute, query, query_ro
from ..security_log import log_event
from ..validation import ValidationError

bp = Blueprint("admin", __name__, url_prefix="/admin")
MAX_RESULTS = 50


def like_pattern(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@bp.get("/users")
@role_required("admin")
def users():
    try:
        q = validation.search_query(request.args.get("q", ""))
    except ValidationError:
        abort(400)
    pattern = like_pattern(q)
    rows = query_ro(                      # read-only connection: least privilege
        "SELECT id, university_id, full_name, email, role, is_active, mfa_enabled, last_login_at FROM users "
        "WHERE full_name LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\' OR IFNULL(university_id, '') LIKE ? ESCAPE '\\' "
        "ORDER BY role, full_name LIMIT ?",
        (pattern, pattern, pattern, MAX_RESULTS),
    )
    return render_template("admin/users.html", users=rows, q=q)


@bp.post("/users/<int:user_id>/active")
@role_required("admin")
@limiter.limit("10 per minute")
def set_active(user_id):
    target = query(
        "SELECT id, email, is_active FROM users WHERE id = ?",
        (user_id,),
        one=True
    )

    if target is None:
        abort(404)

    if target["id"] == g.user_id:
        abort(409)

    require_staff_reauthentication()

    new_state = 0 if target["is_active"] else 1

    execute(
        "UPDATE users SET is_active = ? WHERE id = ?",
        (new_state, user_id)
    )

    if not new_state:
        execute(
            "DELETE FROM sessions WHERE user_id = ?",
            (user_id,)
        )

    log_event(
        "user_disabled" if not new_state else "user_enabled",
        "warning",
        f"user {user_id}"
    )

    return redirect(url_for("admin.users"))
