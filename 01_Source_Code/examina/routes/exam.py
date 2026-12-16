"""Student exam flow and its JSON API (Lectures 3, 4, 6 and 8).

lobby -> start (one attempt only) -> room, one question per page -> autosave API
-> submit -> server-side grading -> signed receipt.

- The room never receives the correct answers.
- The deadline is the server's: saving after it is refused, and an open attempt
  is submitted automatically with what was saved.
- Question numbers in the URL are checked against the real range (Lecture 4:
  boundary checks), and the API accepts only a strict JSON shape (Lecture 3/8).
"""
from flask import Blueprint, abort, current_app, g, jsonify, redirect, render_template, request, url_for

from .. import exams, files, validation
from ..auth import limiter, login_required, role_required
from ..db import get_db, query
from ..security_log import log_event
from ..validation import ValidationError

bp = Blueprint("exam", __name__)


def _student_exam(exam_id: int):
    exam = exams.exam_for_student(exam_id, g.user_id)
    if exam is None:
        log_event("idor_blocked", "warning", f"student asked for exam {exam_id} outside their courses")
        abort(404)
    return exam


@bp.get("/exams/<int:exam_id>")
@role_required("student")
def lobby(exam_id):
    exam = _student_exam(exam_id)
    attempt = exams.attempt_for_student(exam_id, g.user_id)
    if attempt and not attempt["submitted_at"] and exams.phase(exam) == "closed":
        exams.finalize(attempt, exam)
        attempt = exams.attempt_for_student(exam_id, g.user_id)
    attachment = files.file_for_exam(exam_id, "exam_attachment") if exams.phase(exam) != "upcoming" else None
    return render_template("exam/lobby.html", exam=exam, attempt=attempt, phase=exams.phase(exam),
                           count=len(exams.questions(exam_id)), total=exams.total_marks(exam_id),
                           attachment=attachment)


@bp.post("/exams/<int:exam_id>/start")
@role_required("student")
def start(exam_id):
    exam = _student_exam(exam_id)
    if exams.phase(exam) != "open":
        abort(409)
    conn = get_db()
    # INSERT OR IGNORE + UNIQUE(exam_id, student_id): a second start never creates a second attempt.
    cur = conn.execute("INSERT OR IGNORE INTO attempts (exam_id, student_id, started_at) VALUES (?, ?, ?)",
                       (exam_id, g.user_id, exams.to_utc_text(exams.utc_now())))
    conn.commit()
    if cur.rowcount:
        log_event("attempt_started", "info", f"exam {exam_id}")
    return redirect(url_for("exam.room", exam_id=exam_id, q=1))


@bp.get("/exams/<int:exam_id>/room")
@role_required("student")
def room(exam_id):
    exam = _student_exam(exam_id)
    attempt = exams.attempt_for_student(exam_id, g.user_id)
    if attempt is None:
        return redirect(url_for("exam.lobby", exam_id=exam_id))
    if attempt["submitted_at"] or exams.phase(exam) != "open":
        exams.finalize(attempt, exam)
        return redirect(url_for("exam.receipt", exam_id=exam_id))
    questions = exams.questions(exam_id)          # no correct answers loaded
    try:
        # Lecture 4: the question number must be inside 1..N. -1, 0 or 9999 are refused.
        number = validation.int_in_range(request.args.get("q", "1"), 1, len(questions), "Question number")
    except ValidationError:
        log_event("bounds_rejected", "warning", f"question index {request.args.get('q', '')[:12]!r}")
        abort(404)
    answers = exams.saved_answers(attempt["id"])
    return render_template("exam/room.html", exam=exam, attempt=attempt, question=questions[number - 1],
                           number=number, questions=questions, answers=answers,
                           seconds_left=exams.seconds_left(exam),
                           attachment=files.file_for_exam(exam_id, "exam_attachment"),
                           sheet=files.file_for_exam(exam_id, "answer_sheet", g.user_id),
                           upload=request.args.get("upload"))


@bp.post("/exams/<int:exam_id>/submit")
@role_required("student")
def submit(exam_id):
    exam = _student_exam(exam_id)
    attempt = exams.attempt_for_student(exam_id, g.user_id)
    if attempt is None:
        abort(409)
    if exams.finalize(attempt, exam):
        log_event("attempt_submitted", "info", f"exam {exam_id}")
    return redirect(url_for("exam.receipt", exam_id=exam_id))


@bp.get("/exams/<int:exam_id>/receipt")
@role_required("student")
def receipt(exam_id):
    exam = _student_exam(exam_id)
    attempt = exams.attempt_for_student(exam_id, g.user_id)
    if attempt is None or not attempt["submitted_at"]:
        return redirect(url_for("exam.lobby", exam_id=exam_id))
    return render_template("exam/receipt.html", exam=exam, attempt=attempt,
                           answered=len(exams.saved_answers(attempt["id"])),
                           count=len(exams.questions(exam_id)), total=exams.total_marks(exam_id),
                           valid=exams.receipt_is_valid(attempt))


# ---------------------------------------------------------------- JSON API

def _api_error(status: int, message: str):
    return jsonify(ok=False, error=message), status


def _api_attempt(exam_id: int):
    """The API checks the same things as the pages: session, role, ownership, time."""
    if g.get("user") is None or g.get("auth_stage") != "full":
        return None, _api_error(401, "Sign in first.")
    if g.user["role"] != "student":
        log_event("access_denied", "warning", f"role={g.user['role']} called the answers API")
        return None, _api_error(403, "Only students can save answers.")
    exam = exams.exam_for_student(exam_id, g.user_id)
    attempt = exams.attempt_for_student(exam_id, g.user_id) if exam else None
    if attempt is None:
        log_event("idor_blocked", "warning", f"API call for exam {exam_id} without an attempt")
        return None, _api_error(404, "No attempt for this exam.")
    return (exam, attempt), None


def _api_limit():
    return current_app.config.get("API_RATE_LIMIT", "60 per minute")


@bp.post("/api/exams/<int:exam_id>/answers")
@limiter.limit(_api_limit)
def api_save_answer(exam_id):
    found, error = _api_attempt(exam_id)
    if error:
        return error
    exam, attempt = found
    if attempt["submitted_at"] or exams.seconds_left(exam) <= 0:
        return _api_error(409, "Time is up. Your saved answers were submitted.")
    # Lecture 9: an answer is about 30 bytes of JSON. Anything over 1 KB is refused before parsing.
    if (request.content_length or 0) > 1024:
        return _api_error(413, "Request too large.")
    data = request.get_json(silent=True)
    # Lecture 3/8: an exact shape. Unknown keys (like "score") are refused, not ignored.
    if not isinstance(data, dict) or set(data) != {"question_id", "option"}:
        return _api_error(400, "Send exactly question_id and option.")
    try:
        question_id = validation.int_in_range(data["question_id"], 1, 10**9, "question_id")
        option = validation.int_in_range(data["option"], 1, 4, "option")
    except ValidationError as exc:
        return _api_error(400, str(exc))
    if not query("SELECT 1 FROM questions WHERE id = ? AND exam_id = ?", (question_id, exam_id), one=True):
        log_event("idor_blocked", "warning", f"answer for question {question_id} outside exam {exam_id}")
        return _api_error(404, "That question is not part of this exam.")
    conn = get_db()

    with conn:
        conn.execute("BEGIN IMMEDIATE")

        latest = exams.attempt_for_student(
            exam_id, g.user_id
        )

        if (
            latest is None
            or latest["submitted_at"]
            or exams.phase(exam) != "open"
        ):
            return _api_error(
                409,
                "This attempt is closed."
            )

        conn.execute(
            "INSERT INTO answers "
            "(attempt_id, question_id, chosen_option, saved_at) "
            "VALUES (?, ?, ?, ?) "
            "ON CONFLICT(attempt_id, question_id) "
            "DO UPDATE SET "
            "chosen_option = excluded.chosen_option, "
            "saved_at = excluded.saved_at",
            (
                latest["id"],
                question_id,
                option,
                exams.to_utc_text(exams.utc_now())
            )
        )
    return jsonify(ok=True, saved=len(exams.saved_answers(attempt["id"])), seconds_left=exams.seconds_left(exam))


@bp.get("/api/exams/<int:exam_id>/timer")
@limiter.limit(_api_limit)
def api_timer(exam_id):
    found, error = _api_attempt(exam_id)
    if error:
        return error
    exam, _attempt = found
    return jsonify(ok=True, seconds_left=exams.seconds_left(exam))


@bp.post("/exams/<int:exam_id>/answer-sheet")
@role_required("student")
def upload_answer_sheet(exam_id):
    """Optional scanned working, as one PDF, only while the attempt is open."""
    exam = _student_exam(exam_id)
    attempt = exams.attempt_for_student(exam_id, g.user_id)
    if attempt is None or attempt["submitted_at"] or exams.phase(exam) != "open":
        abort(409)
    back = url_for("exam.room", exam_id=exam_id, q=request.form.get("q", "1")[:4] or "1")
    try:
        files.save_upload(request.files.get("pdf"), "answer_sheet", g.user_id, exam_id)
    except ValidationError as exc:
        log_event("upload_rejected", "warning", f"answer sheet for exam {exam_id}: {exc}"[:200])
        return redirect(back + "&upload=rejected")
    return redirect(back + "&upload=ok")


# ---------------------------------------------------------------- downloads

def can_read(row) -> bool:
    """Lecture 7: who may read which file. Checked on every download."""
    user, role = g.user, g.user["role"]
    exam = query("SELECT * FROM exams WHERE id = ?", (row["exam_id"],), one=True)
    if exam is None:
        return False
    if role == "instructor":
        return exam["instructor_id"] == user["id"]
    if role == "student":
        if row["kind"] == "answer_sheet":
            return row["owner_id"] == user["id"]
        # The exam paper: enrolled, published, and only once the exam has opened.
        return (exams.exam_for_student(exam["id"], user["id"]) is not None
                and exams.phase(exam) != "upcoming")
    return False          # least privilege: the admin manages accounts, not exam papers


@bp.get("/files/<int:file_id>")
@login_required
def download(file_id):
    row = query("SELECT * FROM files WHERE id = ?", (file_id,), one=True)
    if row is None or not can_read(row):
        log_event("idor_blocked", "warning", f"download of file {file_id} refused")
        abort(404)
    response = files.send(row)
    if response is None:
        abort(409)
    log_event("file_downloaded", "info", f"file {file_id}")
    return response
