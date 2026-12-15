"""Public pages, seen before sign-in."""
from flask import Blueprint, render_template

from ..db import query

bp = Blueprint("public", __name__)


@bp.get("/")
def index():
    # Fixed SQL with no user input; counts only, no personal data on a public page.
    row = query(
        "SELECT (SELECT COUNT(*) FROM exams WHERE status != 'draft') AS exams, "
        "(SELECT COUNT(*) FROM users WHERE role = 'student') AS students, "
        "(SELECT COUNT(*) FROM questions) AS questions, "
        "(SELECT COUNT(*) FROM security_log) AS events",
        one=True,
    )
    return render_template("index.html", stats=row)
