"""Instructor: create, read, update and delete exams and their questions (CRUD).

Every exam lookup includes "AND instructor_id = ?". Changing the exam ID in
the URL to someone else's exam returns 404, as if it did not exist, and the
attempt is logged (Lecture 6/8: object-level authorization, IDOR).
Published exams are frozen: questions cannot change once students can see the exam.
"""
from flask import Blueprint, abort, g, redirect, render_template, request, url_for

from .. import exams, files, validation
from ..auth import role_required, require_staff_reauthentication, limiter
from ..db import execute, get_db, query
from ..security_log import log_event
from ..validation import ValidationError

bp = Blueprint("instructor", __name__, url_prefix="/instructor")


def _own_exam(exam_id: int):
    exam = exams.exam_for_instructor(exam_id, g.user_id)
    if exam is None:
        log_event("idor_blocked", "warning", f"instructor asked for exam {exam_id} that is not theirs")
        abort(404)
    return exam


def _exam_form(form) -> tuple[dict, list[str]]:
    clean, errors = {}, []
    checks = (
        ("title", lambda v: validation.exam_title(v)),
        ("course_id", lambda v: validation.int_in_range(v, 1, 100000, "Course")),
        ("starts_at", lambda v: exams.local_input_to_utc(validation.local_datetime(v))),
        ("duration_min", lambda v: validation.int_in_range(v, 5, 180, "Duration (minutes)")),
    )
    for field, check in checks:
        try:
            clean[field] = check(form.get(field))
        except ValidationError as exc:
            errors.append(str(exc))
    if "course_id" in clean and not query("SELECT 1 FROM courses WHERE id = ?", (clean["course_id"],), one=True):
        errors.append("Choose a course from the list.")
    return clean, errors


def _render_exam_form(exam=None, form=None, errors=None, status=200):
    courses = query("SELECT id, code, title FROM courses ORDER BY code")
    return render_template("instructor/exam_form.html", exam=exam, form=form or {}, errors=errors or [],
                           courses=courses), status


@bp.route("/exams/new", methods=["GET", "POST"])
@role_required("instructor")
def new_exam():
    if request.method == "GET":
        return _render_exam_form()
    clean, errors = _exam_form(request.form)
    if errors:
        return _render_exam_form(form=request.form, errors=errors, status=400)
    exam_id = execute(
        "INSERT INTO exams (course_id, instructor_id, title, starts_at, duration_min, status) "
        "VALUES (?, ?, ?, ?, ?, 'draft')",
        (clean["course_id"], g.user_id, clean["title"], clean["starts_at"], clean["duration_min"]),
    )
    log_event("exam_created", "info", f"exam {exam_id}")
    return redirect(url_for("instructor.exam_detail", exam_id=exam_id))


@bp.route("/exams/<int:exam_id>/edit", methods=["GET", "POST"])
@role_required("instructor")
def edit_exam(exam_id):
    exam = _own_exam(exam_id)
    if exam["status"] != "draft":
        abort(409)
    if request.method == "GET":
        form = dict(exam)
        form["starts_at"] = exams.utc_to_input(exam["starts_at"])
        return _render_exam_form(exam=exam, form=form)
    clean, errors = _exam_form(request.form)
    if errors:
        return _render_exam_form(exam=exam, form=request.form, errors=errors, status=400)
    execute("UPDATE exams SET course_id = ?, title = ?, starts_at = ?, duration_min = ? "
            "WHERE id = ? AND instructor_id = ? AND status = 'draft'",
            (clean["course_id"], clean["title"], clean["starts_at"], clean["duration_min"], exam_id, g.user_id))
    log_event("exam_updated", "info", f"exam {exam_id}")
    return redirect(url_for("instructor.exam_detail", exam_id=exam_id))


@bp.post("/exams/<int:exam_id>/delete")
@role_required("instructor")
def delete_exam(exam_id):
    exam = _own_exam(exam_id)
    if exam["status"] != "draft":
        abort(409)
    execute("DELETE FROM exams WHERE id = ? AND instructor_id = ? AND status = 'draft'", (exam_id, g.user_id))
    log_event("exam_deleted", "warning", f"exam {exam_id} '{exam['title']}'")
    return redirect(url_for("dashboard.instructor"))


@bp.get("/exams/<int:exam_id>")
@role_required("instructor")
def exam_detail(exam_id):
    exam = _own_exam(exam_id)
    exams.close_expired_attempts(exam)
    return _detail(exam)


@bp.post("/exams/<int:exam_id>/questions")
@role_required("instructor")
def add_question(exam_id):
    exam = _own_exam(exam_id)
    if exam["status"] != "draft":
        abort(409)
    form, errors, clean = request.form, [], {}
    try:
        clean["body"] = validation.question_text(form.get("body"), "Question", 500)
        clean["options"] = [validation.question_text(form.get(f"option_{i}"), f"Option {i}", 200)
                            for i in range(1, 5)]
        clean["correct"] = validation.int_in_range(form.get("correct_option"), 1, 4, "Correct option")
        clean["marks"] = validation.int_in_range(form.get("marks", "1"), 1, 100, "Marks")
    except ValidationError as exc:
        errors.append(str(exc))
    count = query("SELECT COUNT(*) AS n, COALESCE(MAX(position), 0) AS last FROM questions WHERE exam_id = ?",
                  (exam_id,), one=True)
    if count["n"] >= exams.MAX_QUESTIONS:
        errors.append(f"An exam can have at most {exams.MAX_QUESTIONS} questions.")
    if errors:
        return _detail(exam, errors=errors, form=form, status=400)
    content, answer_key = exams.encrypt_question(exam_id, clean["body"], clean["options"], clean["correct"])
    execute("INSERT INTO questions (exam_id, position, content, answer_key, marks) VALUES (?, ?, ?, ?, ?)",
            (exam_id, count["last"] + 1, content, answer_key, clean["marks"]))
    return redirect(url_for("instructor.exam_detail", exam_id=exam_id) + "#questions")


@bp.post("/exams/<int:exam_id>/questions/<int:question_id>/delete")
@role_required("instructor")
def delete_question(exam_id, question_id):
    exam = _own_exam(exam_id)
    if exam["status"] != "draft":
        abort(409)
    execute("DELETE FROM questions WHERE id = ? AND exam_id = ?", (question_id, exam_id))
    return redirect(url_for("instructor.exam_detail", exam_id=exam_id) + "#questions")


@bp.post("/exams/<int:exam_id>/publish")
@role_required("instructor")
def publish(exam_id):
    exam = _own_exam(exam_id)
    if exam["status"] != "draft" or not exams.questions(exam_id):
        abort(409)
    if exams.phase(exam) != "upcoming":
        return _detail(exam, errors=["The start time has passed. Edit the exam and choose a later start."], status=400)
    execute("UPDATE exams SET status = 'published' WHERE id = ? AND instructor_id = ?", (exam_id, g.user_id))
    log_event("exam_published", "info", f"exam {exam_id}")
    return redirect(url_for("instructor.exam_detail", exam_id=exam_id))


@bp.post("/exams/<int:exam_id>/release")
@role_required("instructor")
@limiter.limit("10 per minute")
def release_results(exam_id):
    exam = _own_exam(exam_id)

    if exam["status"] != "published" or exams.phase(exam) != "closed":
        abort(409)

    require_staff_reauthentication()

    exams.close_expired_attempts(exam)

    execute(
        "UPDATE exams SET status = 'results_out' "
        "WHERE id = ? AND instructor_id = ?",
        (exam_id, g.user_id)
    )

    log_event(
        "results_released",
        "info",
        f"exam {exam_id}"
    )

    return redirect(
        url_for("instructor.results", exam_id=exam_id)
    )


@bp.get("/exams/<int:exam_id>/results")
@role_required("instructor")
def results(exam_id):
    exam = _own_exam(exam_id)
    exams.close_expired_attempts(exam)
    rows = query("SELECT a.*, u.full_name, u.university_id FROM attempts a JOIN users u ON u.id = a.student_id "
                 "WHERE a.exam_id = ? ORDER BY u.full_name", (exam_id,))
    sheets = {f["owner_id"]: f for f in query("SELECT * FROM files WHERE exam_id = ? AND kind = 'answer_sheet'", (exam_id,))}
    attempts = [dict(r, receipt_ok=exams.receipt_is_valid(r), sheet=sheets.get(r["student_id"])) for r in rows]
    for a in attempts:
        if a["submitted_at"] and not a["receipt_ok"]:
            log_event("receipt_mismatch", "critical", f"attempt {a['id']} no longer matches its signed receipt")
    return render_template("instructor/results.html", exam=exam, attempts=attempts,
                           total=exams.total_marks(exam_id))


@bp.post("/exams/<int:exam_id>/attachment")
@role_required("instructor")
def upload_attachment(exam_id):
    """The exam paper as a PDF. Only before the exam starts; students get it when it opens."""
    exam = _own_exam(exam_id)
    if exams.phase(exam) != "upcoming":
        abort(409)
    try:
        files.save_upload(request.files.get("pdf"), "exam_attachment", g.user_id, exam_id)
    except ValidationError as exc:
        log_event("upload_rejected", "warning", f"exam attachment for exam {exam_id}: {exc}"[:200])
        return _detail(exam, errors=[str(exc)], status=400)
    return redirect(url_for("instructor.exam_detail", exam_id=exam_id) + "#attachment")


def _detail(exam, errors=None, form=None, status=200):
    return render_template("instructor/exam_detail.html", exam=exam, phase=exams.phase(exam),
                           questions=exams.questions(exam["id"], with_answers=True),
                           total=exams.total_marks(exam["id"]), form=form or {}, errors=errors or [],
                           attachment=files.file_for_exam(exam["id"], "exam_attachment")), status
