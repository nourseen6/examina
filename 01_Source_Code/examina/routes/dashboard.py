"""Dashboards, one per role (Lecture 6: RBAC enforced on the server).

Each page says which roles may open it. A student who types /admin in the
address bar gets 403 and the attempt goes to the security log.
Step 3 adds the exam features to these pages.
"""
from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from .. import exams as exam_rules
from .. import validation
from ..auth import dashboard_url, login_required, role_required
from ..db import query, query_ro
from ..validation import ValidationError
from .admin import MAX_RESULTS, like_pattern

bp = Blueprint("dashboard", __name__)


@bp.get("/dashboard")
@login_required
def home():
    return redirect(dashboard_url(g.user["role"]))


@bp.get("/student")
@role_required("student")
def student():
    rows = query(
        "SELECT e.id, e.title, e.starts_at, e.duration_min, e.status, c.code, c.title AS course, "
        "a.submitted_at, a.score, a.receipt_code, "
        "(SELECT COALESCE(SUM(marks), 0) FROM questions q WHERE q.exam_id = e.id) AS total "
        "FROM exams e JOIN courses c ON c.id = e.course_id "
        "JOIN enrollments en ON en.course_id = c.id "
        "LEFT JOIN attempts a ON a.exam_id = e.id AND a.student_id = en.student_id "
        "WHERE en.student_id = ? AND e.status != 'draft' ORDER BY e.starts_at",
        (g.user_id,),
    )
    exams = [dict(r, phase=exam_rules.phase(r)) for r in rows]
    return render_template("dashboard/student.html", exams=exams)


@bp.get("/instructor")
@role_required("instructor")
def instructor():
    rows = query(
        "SELECT e.id, e.title, e.starts_at, e.duration_min, e.status, c.code, "
        "(SELECT COUNT(*) FROM questions q WHERE q.exam_id = e.id) AS questions, "
        "(SELECT COUNT(*) FROM attempts a WHERE a.exam_id = e.id) AS attempts "
        "FROM exams e JOIN courses c ON c.id = e.course_id WHERE e.instructor_id = ? ORDER BY e.starts_at",
        (g.user_id,),
    )
    exams = [dict(r, phase=exam_rules.phase(r)) for r in rows]
    return render_template("dashboard/instructor.html", exams=exams)


@bp.get("/search")
@login_required
def search():
    """One search box for everyone. Each role searches only what it may see."""
    try:
        q = validation.search_query(request.args.get("q", ""))
    except ValidationError:
        abort(400)
    results = []
    if q:
        pattern = like_pattern(q)
        role = g.user["role"]
        if role == "student":
            results = query(
                "SELECT e.id, e.title, e.starts_at, c.code FROM exams e JOIN courses c ON c.id = e.course_id "
                "JOIN enrollments en ON en.course_id = c.id AND en.student_id = ? "
                "WHERE e.status != 'draft' AND (e.title LIKE ? ESCAPE '\\' OR c.code LIKE ? ESCAPE '\\' "
                "OR c.title LIKE ? ESCAPE '\\') ORDER BY e.starts_at LIMIT ?",
                (g.user_id, pattern, pattern, pattern, MAX_RESULTS))
        elif role == "instructor":
            results = query(
                "SELECT e.id, e.title, e.starts_at, c.code FROM exams e JOIN courses c ON c.id = e.course_id "
                "WHERE e.instructor_id = ? AND (e.title LIKE ? ESCAPE '\\' OR c.code LIKE ? ESCAPE '\\' "
                "OR c.title LIKE ? ESCAPE '\\') ORDER BY e.starts_at LIMIT ?",
                (g.user_id, pattern, pattern, pattern, MAX_RESULTS))
        else:
            return redirect(url_for("admin.users", q=q))
    return render_template("dashboard/search.html", q=q, results=results)


@bp.get("/admin")
@role_required("admin")
def admin():
    counts = query_ro(
        "SELECT (SELECT COUNT(*) FROM users WHERE role = 'student') AS students, "
        "(SELECT COUNT(*) FROM users WHERE role = 'instructor') AS instructors, "
        "(SELECT COUNT(*) FROM sessions WHERE stage = 'full') AS sessions, "
        "(SELECT COUNT(*) FROM security_log WHERE severity != 'info') AS alerts",
        one=True,
    )
    events = query_ro(
        "SELECT l.created_at, l.event, l.severity, l.ip, l.detail, u.email FROM security_log l "
        "LEFT JOIN users u ON u.id = l.user_id ORDER BY l.id DESC LIMIT 30"
    )
    return render_template("dashboard/admin.html", counts=counts, events=events)
