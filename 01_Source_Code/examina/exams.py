"""Exam rules, in one place (Step 3).

- Times are stored in UTC and shown in Cairo time.
- The server is the clock: an exam opens and closes by the server's time, never
  the browser's (Lecture 3: never trust the client).
- Correct answers never leave the server. The exam room receives questions
  and options only; grading happens here (Lecture 8: protect sensitive data).
- Every exam, question and attempt is fetched together with its owner, so one
  user can never reach another user's object by changing an ID in the URL
  (Lecture 6 and 8: object-level authorization, IDOR).
- A submitted attempt gets a receipt: a SHA-256 of the answers, signed with
  HMAC. If anyone later edits the answers or the score in the database, the
  receipt no longer matches (Lecture 6: integrity, non-repudiation).
"""
import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from . import crypto
from .db import execute, get_db, query
from .validation import ValidationError

LOCAL_TZ = ZoneInfo("Africa/Cairo")
UTC_FMT = "%Y-%m-%d %H:%M:%S"
SUBMIT_GRACE_SECONDS = 10      # network delay allowed after the deadline
MAX_QUESTIONS = 100            # same limit as the database CHECK


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def parse_utc(value: str) -> datetime:
    return datetime.strptime(value, UTC_FMT).replace(tzinfo=timezone.utc)


def to_utc_text(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime(UTC_FMT)


def local_input_to_utc(value: str) -> str:
    """2026-12-20T10:00 typed in Cairo time -> '2026-12-20 08:00:00' UTC."""
    try:
        local = datetime.strptime(value, "%Y-%m-%dT%H:%M").replace(tzinfo=LOCAL_TZ)
    except ValueError as exc:
        raise ValidationError("Choose a valid start date and time.") from exc
    return to_utc_text(local)


def show_local(utc_text: str | None, fmt: str = "%a %d %b %Y, %H:%M") -> str:
    if not utc_text:
        return "-"
    return parse_utc(utc_text).astimezone(LOCAL_TZ).strftime(fmt)


def utc_to_input(utc_text: str) -> str:
    return parse_utc(utc_text).astimezone(LOCAL_TZ).strftime("%Y-%m-%dT%H:%M")


# ---------------------------------------------------------------- exam window

def window(exam) -> tuple[datetime, datetime]:
    start = parse_utc(exam["starts_at"])
    return start, start + timedelta(minutes=exam["duration_min"])


def phase(exam, now: datetime | None = None) -> str:
    """upcoming, open or closed, by the server clock."""
    now = now or utc_now()
    start, end = window(exam)
    if now < start:
        return "upcoming"
    return "open" if now < end else "closed"


def seconds_left(exam, now: datetime | None = None) -> int:
    now = now or utc_now()
    return max(0, int((window(exam)[1] - now).total_seconds()))


# ---------------------------------------------------------------- lookups with ownership built in

def exam_for_instructor(exam_id: int, instructor_id: int):
    return query("SELECT e.*, c.code, c.title AS course FROM exams e JOIN courses c ON c.id = e.course_id "
                 "WHERE e.id = ? AND e.instructor_id = ?", (exam_id, instructor_id), one=True)


def exam_for_student(exam_id: int, student_id: int):
    """Only published exams of a course the student is enrolled in."""
    return query("SELECT e.*, c.code, c.title AS course FROM exams e JOIN courses c ON c.id = e.course_id "
                 "JOIN enrollments en ON en.course_id = e.course_id AND en.student_id = ? "
                 "WHERE e.id = ? AND e.status != 'draft'", (student_id, exam_id), one=True)


def attempt_for_student(exam_id: int, student_id: int):
    return query("SELECT * FROM attempts WHERE exam_id = ? AND student_id = ?", (exam_id, student_id), one=True)


def encrypt_question(exam_id: int, body: str, options: list[str], correct: int) -> tuple[str, str]:
    content = crypto.encrypt(json.dumps({"body": body, "options": options}), f"question:{exam_id}")
    answer_key = crypto.encrypt(str(correct), f"answer:{exam_id}")
    return content, answer_key


def questions(exam_id: int, with_answers: bool = False) -> list[dict]:
    """The one place that reads questions. They are stored encrypted (Step 5).
    The exam room calls this with with_answers=False: the answer key is never
    even decrypted, so it cannot leak into a page by mistake."""
    rows = query("SELECT * FROM questions WHERE exam_id = ? ORDER BY position", (exam_id,))
    out = []
    for r in rows:
        data = json.loads(crypto.decrypt(r["content"], f"question:{exam_id}"))
        q = {"id": r["id"], "position": r["position"], "body": data["body"], "marks": r["marks"],
             "options": list(data["options"])[:4]}
        if with_answers:
            correct = int(crypto.decrypt(r["answer_key"], f"answer:{exam_id}"))
            if not 1 <= correct <= 4:                    # re-checked after decryption
                raise crypto.DecryptionError("answer key out of range")
            q["correct"] = correct
        out.append(q)
    return out


def saved_answers(attempt_id: int) -> dict[int, int]:
    return {r["question_id"]: r["chosen_option"]
            for r in query("SELECT question_id, chosen_option FROM answers WHERE attempt_id = ?", (attempt_id,))}


# ---------------------------------------------------------------- submission, grading, receipt

def _receipt_message(attempt, answers: dict[int, int], score: int) -> tuple[str, str]:
    canonical = json.dumps(sorted(answers.items()), separators=(",", ":"))
    answers_hash = hashlib.sha256(canonical.encode()).hexdigest()
    message = "|".join(str(x) for x in (attempt["id"], attempt["exam_id"], attempt["student_id"],
                                         attempt["submitted_at"], score, answers_hash))
    return answers_hash, message


def finalize(attempt, exam) -> bool:
    """Grade and seal an attempt exactly once."""
    conn = get_db()

    with conn:
        conn.execute("BEGIN IMMEDIATE")

        attempt = query(
            "SELECT * FROM attempts WHERE id = ?",
            (attempt["id"],),
            one=True
        )

        if attempt is None or attempt["submitted_at"]:
            return False

        key = {
            q["id"]: (q["correct"], q["marks"])
            for q in questions(exam["id"], with_answers=True)
        }

        answers = saved_answers(attempt["id"])

        score = sum(
            marks
            for qid, (correct, marks) in key.items()
            if answers.get(qid) == correct
        )

        submitted_at = min(utc_now(), window(exam)[1])

        row = dict(attempt)
        row["submitted_at"] = to_utc_text(submitted_at)

        answers_hash, message = _receipt_message(
            row, answers, score
        )

        code = "EXM-" + secrets.token_hex(4).upper()

        cur = conn.execute(
            "UPDATE attempts SET submitted_at = ?, "
            "score = ?, receipt_code = ?, "
            "receipt_hash = ?, receipt_sig = ? "
            "WHERE id = ? AND submitted_at IS NULL",
            (
                row["submitted_at"],
                score,
                code,
                answers_hash,
                crypto.sign(message, "receipt"),
                attempt["id"]
            )
        )

        return cur.rowcount == 1


def receipt_is_valid(attempt) -> bool:
    """Recompute the receipt from what the database holds now and check the signature."""
    if not attempt["submitted_at"]:
        return False
    answers = saved_answers(attempt["id"])
    answers_hash, message = _receipt_message(attempt, answers, attempt["score"])
    return answers_hash == attempt["receipt_hash"] and crypto.verify_signature(message, "receipt",
                                                                                attempt["receipt_sig"])


def total_marks(exam_id: int) -> int:
    row = query("SELECT COALESCE(SUM(marks), 0) AS total FROM questions WHERE exam_id = ?", (exam_id,), one=True)
    return row["total"]


def close_expired_attempts(exam) -> None:
    """Attempts left open after the deadline are submitted with what was saved."""
    if phase(exam) != "closed":
        return
    for attempt in query("SELECT * FROM attempts WHERE exam_id = ? AND submitted_at IS NULL", (exam["id"],)):
        finalize(attempt, exam)

def auto_submit_expired_attempts() -> int:
    """Submit expired attempts without browser requests."""
    from flask import current_app
    from .security_log import log_event

    rows = query(
        "SELECT a.id AS attempt_id, e.* "
        "FROM attempts a "
        "JOIN exams e ON e.id = a.exam_id "
        "WHERE a.submitted_at IS NULL "
        "AND e.status = 'published' "
        "AND datetime(e.starts_at, "
        "'+' || e.duration_min || ' minutes') <= ?",
        (to_utc_text(utc_now()),)
    )

    count = 0

    for exam in rows:
        try:
            attempt = query(
                "SELECT * FROM attempts WHERE id = ?",
                (exam["attempt_id"],),
                one=True
            )

            if attempt and finalize(attempt, exam):
                count += 1

                log_event(
                    "attempt_auto_submitted",
                    "info",
                    f"attempt {attempt['id']}",
                    user_id=attempt["student_id"]
                )

        except Exception:
            get_db().rollback()
            current_app.logger.exception(
                "Automatic submission failed for attempt %s",
                exam["attempt_id"]
            )

    return count