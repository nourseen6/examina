"""Dashboards, one per role (Lecture 6: RBAC enforced on the server).

Each page says which roles may open it. A student who types /admin in the
address bar gets 403 and the attempt goes to the security log.
Step 3 adds the exam features to these pages.
"""
from flask import Blueprint, g, redirect, render_template

from ..auth import dashboard_url, login_required, role_required
from ..db import query

bp = Blueprint("dashboard", __name__)


@bp.get("/dashboard")
@login_required
def home():
    return redirect(dashboard_url(g.user["role"]))


@bp.get("/student")
@role_required("student")
def student():
    exams = query(
        "SELECT e.title, e.starts_at, e.duration_min, e.status, c.code, c.title AS course "
        "FROM exams e JOIN courses c ON c.id = e.course_id "
        "JOIN enrollments en ON en.course_id = c.id "
        "WHERE en.student_id = ? AND e.status != 'draft' ORDER BY e.starts_at",
        (g.user_id,),
    )
    return render_template("dashboard/student.html", exams=exams)


@bp.get("/instructor")
@role_required("instructor")
def instructor():
    exams = query(
        "SELECT e.title, e.starts_at, e.duration_min, e.status, c.code, "
        "(SELECT COUNT(*) FROM questions q WHERE q.exam_id = e.id) AS questions "
        "FROM exams e JOIN courses c ON c.id = e.course_id WHERE e.instructor_id = ? ORDER BY e.starts_at",
        (g.user_id,),
    )
    return render_template("dashboard/instructor.html", exams=exams)


@bp.get("/admin")
@role_required("admin")
def admin():
    counts = query(
        "SELECT (SELECT COUNT(*) FROM users WHERE role = 'student') AS students, "
        "(SELECT COUNT(*) FROM users WHERE role = 'instructor') AS instructors, "
        "(SELECT COUNT(*) FROM sessions WHERE stage = 'full') AS sessions, "
        "(SELECT COUNT(*) FROM security_log WHERE severity != 'info') AS alerts",
        one=True,
    )
    events = query(
        "SELECT l.created_at, l.event, l.severity, l.ip, l.detail, u.email FROM security_log l "
        "LEFT JOIN users u ON u.id = l.user_id ORDER BY l.id DESC LIMIT 30"
    )
    return render_template("dashboard/admin.html", counts=counts, events=events)
